# Changelog

All notable changes to **SkillOps** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [1.7.0] - 2026-12-07

### Added
- **Web Quality, Core Web Vitals & Accessibility Audit Skill (`web-quality-audit`):** Migrated and hardened into the `arch-quality` track. Comprehensive quality reviews combining live browser evidence with static source inspection across Performance (LCP, INP, CLS), Accessibility (WCAG 2.1 AA), Technical SEO, Best Practices, and Agentic Browsing. Includes deterministic Python 3 CLI auditor (`audit_web_quality.py`), cross-platform Node.js analyzer (`analyze.mjs`), deep technical reference checklist (`references/audit-checklist.md`), and 28-agent transpiler support.
- **PostgreSQL Semantic & Hybrid Search Skill (`postgres-semantic-search`):** Migrated and hardened into the `ai-engineering` track. Features end-to-end design, tuning, and debugging of semantic and hybrid retrieval systems with `pgvector` (HNSW/IVFFlat), full-text search, trigram matching, ParadeDB BM25 (`pg_search`), and cross-encoder reranking. Includes 7 battle-tested SQL building blocks (`scripts/*.sql`), 5 deep reference guides (`references/*.md`), deterministic CLI AST/SQL auditor (`audit_postgres_search.py`), and 28-agent transpiler support.
- **Gemini Logo & AI Watermark Remover (`gemini-logo-remover`):** Migrated and hardened into the `ai-engineering` track. Features deterministic OpenCV inpainting (Telea and Navier-Stokes), corner preset calculations (`bottom_right`, `bottom_left`, `top_right`, `top_left`), explicit bounding-box coordinates, pure-Python binary image dimension parsing for PNG/BMP/WebP/JPEG, and compliant `ScriptOutputSchema` JSON execution for agent workflows.
- **Design Taste & Anti-Slop Frontend Skill (`design-taste-frontend`):** Ported Leon Lin's ([@Leonxlnx](https://github.com/Leonxlnx)) acclaimed `tasteskill v2` into the `arch-quality` track. Features empirical art directions from 247 award-winning gallery sites, 9 curated design databases (`library/*.json`), ready-to-use UI assets, deterministic anti-slop Python companion linter (`lint_frontend_design.py`), and cross-runtime transpilation for all 28 coding agent harnesses.
- **Transpiler & Auditor Expansion:** Added `library/` to `BUNDLEABLE_PREFIXES` in `src/auditor/parser.ts` and `src/sync/renderers/companion-paths.ts` to bundle design system JSON libraries across runtime targets.

---

## [1.6.0] - 2026-11-19

### Added
- **Expanded Catalog — 12 Hybrid Executable Skills (`#235`, `#244`):** Added 8 new pure-stdlib Python companion skills (3 per track across `ai-engineering`, `python-backend`, `arch-quality`, and `token-economy`), complete with `evals/evals.json`, `evals/benchmark.json`, bounded reads, symlink/junction protections, and `ScriptOutputSchema` JSON output:
  - `ai-engineering`: `prompt-injection-guard`, `structured-output-schema-guard`
  - `python-backend`: `pytest-fixture-auditor`, `pydantic-v2-boundary-guard`
  - `arch-quality`: `sql-migration-safety-guard`, `nextjs-security-headers-auditor`
  - `token-economy`: `skill-token-budget-lint`, `json-schema-compactor`
- **Expanded Catalog — 6 Context-Isolated Subagents (`#236`, `#245`):** Added 4 new read-only `INV-SKILL-04` subagents (`test-failure-triager`, `dependency-supply-chain-auditor`, `api-contract-verifier`, `dead-code-and-bloat-scout`) alongside `context-scout` and `security-diff-reviewer`.
- **Vendor-Spec Transpilers & Aider/Zed Alignment (`#220`, `#243`):** Aligned Claude Code subagents to PascalCase `tools` + `disallowedTools`, Copilot `.agent.md` native tools, Codex `.codex/agents/<name>.toml` + `.agents/skills/` + auto-managed `AGENTS.md`, spec-compliant TOML escaping (`\u007F` and `\UXXXXXXXX`), `.aider.conf.yml` `read:` sync/strip with SHA-256 drift checks, Zed `.agents/skills` progressive directories, and `## Tool & Sandbox Constraints` across all 28 harnesses.
- **Semantic Active-File Routing Signals (`#219`, `#242`):** Added `routing_signals.active_file_globs` to decouple IDE activation globs from repository detection signals (`files_any`).
- **Modularized Security & Sync Subsystems (`#215`, `#234`, `#237`, `#238`):** Decomposed `src/auditor/security.ts` by language/domain (`src/auditor/security/*`) and split the sync engine into modular files (`src/sync/*`), adding catalog caching and removing UI circular dependencies.

### Security & Fixes
- **CI Audit Alignment (`#246`):** Aligned `.github/workflows/ai-ci.yml` `getattr()` reflection checks with `src/auditor/security/python.ts` to eliminate false positives on safe static AST reads while blocking unsafe reflection.
- **Lockfile, CLI Trust & Companion Bundling (`#216`, `#217`, `#218`, `#239`, `#240`, `#241`):** Enforced explicit `--catalog` trust boundaries, typo-aware CLI flag validation, `.skillops.yml` budgets, path redaction, exclusion of `evals/**` from runtime bundles, `~/` `--global` companion path rewriting, and CRLF/LF frontmatter preservation.

---

## [1.5.2] - 2026-11-11

### Fixed
- **Catalog-Agnostic Test Assertions (`#205`, `#209`):** Decoupled [`tests/npx_core.test.ts`](./tests/npx_core.test.ts) and [`tests/router_sync.test.ts`](./tests/router_sync.test.ts) from hardcoded `catalog/` item counts and positional `installedOpts` indices by deriving expected totals from `discoverSkillDirectories()` / `discoverSubagentFiles()`, asserting core entries via `expect.arrayContaining()`, and looking up installed options by `value` so **Track A** catalog contributions never break the core test suite.

### Changed
- **Official GitHub Organization Migration (`@skillops-toolkit`):** Migrated repository URLs, CI/SAST badges, OpenGraph metadata, and governance configurations from `OdevMatheus/SkillOps` to [`skillops-toolkit/SkillOps`](https://github.com/skillops-toolkit/SkillOps).
- **Toolchain & Security Dependency Upgrades (`#206`, `#207`, `#208`):** Upgraded `vitest` to `^5.1.0`, `tsup` / `esbuild`, and `github/codeql-action` to `v4`.

---

## [1.5.1] - 2026-11-10

### Added
- **Deterministic Project Update & Lockfile Sync (`#202`, `#203`):** Added `updateInstalledSkills()` in [`src/sync/adapters.ts`](./src/sync/adapters.ts) and the `skillops update [name...]` (aliases: `sync`, `upgrade`) CLI command in [`src/cli.ts`](./src/cli.ts) to refresh installed Skills and Subagents across all active AI harnesses to the latest catalog version while preserving local user edits via SHA-256 drift detection (with `--dry-run` and `--force` support).
- **Project Status & SHA-256 Drift Diagnostics (`#200`, `#201`):** Added `inspectProjectStatus()` and `formatProjectStatusReport()` in [`src/sync/adapters.ts`](./src/sync/adapters.ts) and the `skillops status` (aliases: `list`, `ls`) CLI command in [`src/cli.ts`](./src/cli.ts) with 5-state SHA-256 artifact classification (`= HEALTHY`, `~ OUTDATED`, `! DRIFT`, `? MISSING`, `+ UNTRACK`) and `table`, `json`, and `markdown` outputs.
- **Multilingual Documentation (`PT-BR` & `ES`):** Added full Portuguese ([`docs/README.pt-BR.md`](./docs/README.pt-BR.md)) and Spanish ([`docs/README.es.md`](./docs/README.es.md)) translations linked from the header of [`README.md`](./README.md).
- **5-Pillar User Trust Model & Security Documentation (`#193`):** Documented the 5-Pillar Supply-Chain Security & User Trust Architecture (`CODEOWNERS` curated registry, `INV-SKILL-06` AST + CodeQL SAST script gate, Anti-Trojan Unicode/boundary guards, Sigstore NPM `--provenance`, and `--dry-run` + `.skillops-lock.json` SHA-256 verification) in [`README.md`](./README.md) and [`.github/SECURITY.md`](./.github/SECURITY.md).
- **`INV-SKILL-06` Security Invariant & Mandatory PR Security Review Checklist (`#192`):** Codified `INV-SKILL-06` (*Zero-Network, Trojan-Free & Boundary-Safe Security Contract*) in [`SKILL_CONTRACT.md`](./SKILL_CONTRACT.md) and added a mandatory supply-chain security review checklist in [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md) and [`CONTRIBUTING.md`](./CONTRIBUTING.md).
- **Anti-Trojan Unicode, Symlink, Binary & Path Containment Guards (`#191`):** Extended [`src/auditor/security.ts`](./src/auditor/security.ts), [`src/auditor/parser.ts`](./src/auditor/parser.ts), and [`src/sync/adapters.ts`](./src/sync/adapters.ts) (`resolveSafeRepoTargetPath`) to block Trojan-Source (CVE-2021-42574) bidirectional control characters, LLM invisible Unicode Tag smuggling (`U+E0000..U+E007F`), zero-width script identifier spoofing, symbolic links, opaque compiled binary/archive payloads (`.exe`, `.dll`, `.so`, `.dylib`, `.bin`, `.wasm`, `.pyc`, `.zip`, `.tar.gz`), and repository boundary path traversal.
- **Catalog Script AST & Lexical Security Scanner (`#190`):** Added [`src/auditor/security.ts`](./src/auditor/security.ts) (`auditSkillSecurity`, `auditCatalogSecurity`) and a Python `ast` security gate in [`.github/workflows/ai-ci.yml`](./.github/workflows/ai-ci.yml) to block outbound network modules (`urllib.request`, `http.client`, `socket`, `requests`, `curl | sh`), dynamic execution/deserialization (`eval`, `exec`, `__import__`, `pickle`, `marshal`, `ctypes`), and unsafe shell execution (`os.system`, `os.popen`, `shell=True`) in catalog Skill scripts with zero false positives on legitimate large skills.
- **Global User Home Directory Scope (`--global` / `-g`) (`#176`):** Added `isGlobalFlag()`, `resolveGlobalHomeDir()`, and `resolveTargetRepoPath()` in [`src/cli.ts`](./src/cli.ts), updated [`src/ui/help.ts`](./src/ui/help.ts), and surfaced `[Global: ~]` scope indicators in [`src/sync/adapters.ts`](./src/sync/adapters.ts) so `npx skillops-cli add -g` and `npx skillops-cli remove -g` install and remove Skills and Subagents directly in `os.homedir()` (`~/.claude/`, `~/.cursor/`, `~/.gemini/`, etc.).
- **Full Skill Folder & Companion File Bundling Across All 28 Targets (`#175`):** Extended `parseSkillDirectory()` in [`src/auditor/parser.ts`](./src/auditor/parser.ts) with recursive `allFiles` discovery and updated `renderSkillFilesForRuntime()` in [`src/sync/adapters.ts`](./src/sync/adapters.ts) so installing a Skill copies all companion files and nested subdirectories (`.py`, `.sh`, `.mjs`, `.json`, `.yaml`, `.txt`, `scripts/`, `references/`, `assets/`, `evals/`) across both `progressive-skill-dir` and rule-based AI IDEs with localized relative paths and complete cleanup on `remove`.
- **Step 1 TUI Auto-Detection & Pre-Selection of Existing Project AI IDEs (`#174`):** Updated `buildInteractiveTargetOptions(repoPath)` and `runCli()` in [`src/cli.ts`](./src/cli.ts) plus badge styling in [`src/ui/prompt.ts`](./src/ui/prompt.ts) so existing repository AI IDE directories are placed at the top of Step 1 with `[detected]` indicators and `initialSelected: true`, and non-interactive `add` defaults to detected project harnesses before falling back to `CORE_RUNTIME_TARGETS`.
- **Selective Per-IDE Uninstallation in Interactive & CLI `remove` (`#173`):** Added `buildInteractiveInstalledTargetOptions()` in [`src/cli.ts`](./src/cli.ts) so interactive `npx skillops-cli remove` prompts **Step 1/2: Select AI IDE(s) to Remove From** whenever 2+ AI IDEs have installed artifacts, and updated `removeSkillOrSubagent()` in [`src/sync/adapters.ts`](./src/sync/adapters.ts) to prune target entries in `.skillops-lock.json` when uninstalling from a single IDE (`-t <ide>`).
- **Lockfile-Independent Removal via IDE Directory Discovery (`#172`):** Added `discoverInstalledArtifactsOnDisk()` in [`src/sync/adapters.ts`](./src/sync/adapters.ts) and updated `removeSkillOrSubagent()`, `cleanSyncedArtifacts()`, and `buildInteractiveInstalledOptions()` in [`src/cli.ts`](./src/cli.ts) so `npx skillops-cli remove` detects and removes installed Skills and Subagents directly from the 28 AI IDE/CLI folders even when `.skillops-lock.json` is absent.
- **Step 2 TUI Installed Status Indicator (`#171`):** Added `detectExistingTargetsForItem()` in [`src/sync/adapters.ts`](./src/sync/adapters.ts) and target-aware hint formatting in [`src/cli.ts`](./src/cli.ts) and [`src/ui/prompt.ts`](./src/ui/prompt.ts) so Step 2 of `npx skillops-cli add` displays `[installed]` (when present in all selected IDEs) or `[installed: <targets>]` (when present in a subset of selected IDEs).
- **`env-secrets-guard` skill (`arch-quality`):** Detects hardcoded credentials, `.env` files tracked by git, and `.env` files missing from `.gitignore` through the stdlib-only [`scan_secrets.py`](./catalog/arch-quality/env-secrets-guard/scripts/scan_secrets.py) (`--json`, exit codes `0`/`1`/`2`, secrets redacted in output).

### Changed
- **Mandatory `CODEOWNERS` Gate & Main Branch Ruleset Hardening (`#189`):** Expanded [`.github/CODEOWNERS`](./.github/CODEOWNERS) with a global `* @OdevMatheus` rule and hardened the `Protect main branch` GitHub Ruleset (`#26051946`) to enforce `require_code_owner_review: true`, `dismiss_stale_reviews_on_push: true`, and required CI/CodeQL status checks before merging.
- **CI/CD & CodeQL Default Branch Alignment (`#188`):** Updated [`.github/workflows/ai-ci.yml`](./.github/workflows/ai-ci.yml), [`.github/workflows/codeql.yml`](./.github/workflows/codeql.yml), [`.github/workflows/release-drafter.yml`](./.github/workflows/release-drafter.yml), [`.github/ISSUE_TEMPLATE/feature_request.yml`](./.github/ISSUE_TEMPLATE/feature_request.yml), [`AGENTS.md`](./AGENTS.md), and [`CONTRIBUTING.md`](./CONTRIBUTING.md) to trigger and reference `main` instead of `master`.

### Removed
- **Outdated `docs/BENCHMARKS.md` (`#179`):** Removed legacy `v1.0.0` benchmark document referencing removed CLI commands (`tokens`, `audit`, `eval`) and retired catalog entries, and dropped `"docs/BENCHMARKS.md"` from `package.json` `files`.

---

## [1.3.10] - 2026-11-06

### Changed
- **Unified Soot, Chalk & Electric Lime TUI Palette (`PR #164`):**
  - Updated [`src/ui/lipgloss.ts`](./src/ui/lipgloss.ts), [`src/ui/terminal.ts`](./src/ui/terminal.ts), [`src/ui/prompt.ts`](./src/ui/prompt.ts), and [`src/ui/help.ts`](./src/ui/help.ts) so all TrueColor (24-bit RGB) pills, badges, and interactive multi-select prompts match the official **SkillOps** Soot (`#0F0F0F`), Chalk (`#FFFFFF`), and Electric Lime (`#DAFA9C`) visual identity.

---

## [1.3.4] - 2026-11-04

### Added
- **Interactive AI IDE / Agent Selector in `skillops add` (`Sprint 13 / Issues #146 & #147`):**
  - Added `buildInteractiveTargetOptions()` in [`src/cli.ts`](./src/cli.ts) and enhanced [`src/ui/prompt.ts`](./src/ui/prompt.ts) (`selectCursorOnEmptySubmit`, custom `tabLabels`, `submitActionLabel`) so `skillops add` prompts the user to explicitly select their AI IDE / Agent (**Step 1/2: Select Your AI IDE / Agent** across `Popular AIs (10)` and `More AIs (10)` tabs with `/` search) before selecting Skills & Agents (**Step 2/2**) whenever `-t` / `--target` is not passed, preventing unwanted multi-IDE folder creation.

---

## [1.3.3] - 2026-11-04

### Added
- **Horizontal Skills / Agents Tabs (`←` / `→`) & Live `/` Search in `skillops add` (`Sprint 12 / Issues #143 & #144`):**
  - Updated [`src/ui/prompt.ts`](./src/ui/prompt.ts) so `skillops add` separates **Skills (10)** and **Agents (9)** into two horizontal pages switched with **`←` / `→`** (or `Tab`), fitting each page entirely on screen with zero vertical scrolling while keeping selections (`Space`) shared across both tabs.
  - Added real-time **`/`** search filtering inside `skillops add` (type any keyword to filter both tabs live, auto-switching tabs when matches are in the other tab, `Backspace` to edit, `Esc` to clear filter) and surfaced `search <query>` in `skillops --help`.

---

## [1.3.2] - 2026-11-04

### Added

- **Interactive Space+Enter Multi-Select Importer (`Sprint 11 / Issues #139 & #140`):**
  - Added [`src/ui/prompt.ts`](./src/ui/prompt.ts) (`createMultiSelectState`, `applyMultiSelectKey`, `renderMultiSelectFrame`, `runMultiSelectPrompt`) launching an interactive terminal selector (`↑`/`↓` to navigate, `Space` to select/deselect multiple Skills & Agents, `a` to toggle all, `Enter` to confirm) **only when `skillops add` is invoked without positional arguments** in an interactive TTY.
  - Added `--all` flag support on `skillops add --all` and optional `[query]` filtering on `skillops list [query]` (`skillops list security`).

### Changed

- **Simplified 5-Command Global Help (`Sprint 11 / Issue #139`):**
  - Streamlined `skillops` / `skillops --help` in [`src/ui/help.ts`](./src/ui/help.ts) to focus on the 5 essential commands (`add [name...]`, `list [query]`, `info <name>`, `remove <name>`, `init`) in `<= 22` lines and `<= 78` columns.

---

## [1.3.1] - 2026-11-03

### Changed

- **Clean Minimalist Terminal UX (`Sprint 10 / Issues #134 & #135`):**
  - Replaced wide 2-line ASCII borders and colorful emojis across [`src/ui/terminal.ts`](./src/ui/terminal.ts) and [`src/ui/help.ts`](./src/ui/help.ts) with a compact, Clack/Vercel-inspired typographic tree layout (`◆`, `│`, `├─`, `╰─`, `✔`, `!`, `✖`, `•`) guaranteed to fit within `<= 78` columns and `<= 34` lines without scrolling or widening the terminal.
  - Compacted `quickstart`, `info`, `search`, `create`, `list`, `sync`/`add`, `route`/`recommend`, and `tokens`/`budget` reports across [`src/framework/index.ts`](./src/framework/index.ts), [`src/sync/adapters.ts`](./src/sync/adapters.ts), [`src/router/bundle_compiler.ts`](./src/router/bundle_compiler.ts), [`src/auditor/token_economy.ts`](./src/auditor/token_economy.ts), and [`src/cli.ts`](./src/cli.ts) with zero emojis and `<= 78`-column tables.

---

## [1.3.0] - 2026-11-03

### Added

- **Zero-Dependency ANSI TUI Aesthetic Engine (`Sprint 9 / Issue #125`):**
  - Added [`src/ui/terminal.ts`](./src/ui/terminal.ts) providing zero-dependency ANSI color/style helpers (respecting `NO_COLOR`, `FORCE_COLOR`, and TTY detection), Unicode rounded box panels (`renderBox`), official SkillOps Framework & Library header banners (`renderHeaderBanner`), ANSI-aware aligned tables (`renderTable`), visual token budget progress bars (`renderTokenBar` / `renderProgressBar`), semantic status/type badges (`formatBadge`), guided next-step footers (`renderNextSteps`), and how-to-use-in-your-AI cards (`renderHowToUseInAi`).
- **Library Explorer, 1-Step Quickstart & Framework Scaffolder (`Sprint 9 / Issue #126`):**
  - Added [`src/framework/index.ts`](./src/framework/index.ts) implementing:
    - `npx skillops-cli quickstart` (alias `setup`): 1-command onboarding wizard that detects repository stack + active AI harnesses, routes and installs the optimal collision-free Skill + Subagent bundle, registers the local MCP server across detected IDEs, and prints an interactive guide on how to invoke each installed artifact.
    - `npx skillops-cli info <name>` (aliases `show`, `inspect`): Detailed TUI inspection card for any Skill or Context-Isolated Subagent with L1/L2 token metrics, Level 3 scripts, TDD benchmark lift, and exact invocation instructions for Claude Code, Cursor, Antigravity, Codex, Windsurf, Copilot, etc.
    - `npx skillops-cli search <query>` (alias `find`): Keyword, tag, track, and trigger phrase search across all Hybrid Skills and Context-Isolated Subagents (`--type skill|subagent`).
    - `npx skillops-cli create <skill|subagent> <name>` (alias `new`): 1-command Framework Scaffolder that generates a complete contract-compliant custom Skill (`SKILL.md` meeting `INV-SKILL-01..04`, executable `scripts/<name>_check.py --json`, and `evals/evals.json`) or Context-Isolated Subagent (`SUBAGENT.md` with `max_output_tokens: 400`).
  - Added intuitive command and flag aliases across [`src/cli.ts`](./src/cli.ts): `install` / `i` (`add`), `uninstall` / `rm` (`remove`), `recommend` (`route`), `budget` (`tokens`), `--project` / `-p` (`--repo`), and `--harness` / `-t` (`--targets`).
- **3-Pillar Framework/Library Help System, Per-Command `--help`, Fuzzy Typo Suggestions & Interactive Reports (`Sprint 9 / Issue #127`):**
  - Added [`src/ui/help.ts`](./src/ui/help.ts) organizing `npx skillops-cli --help` around SkillOps's 3 core pillars (**1. Library of High-End Skills & Subagents**, **2. Framework for Building Custom Skills & Subagents**, **3. Universal Runtime Sync, Token Economy & Diagnostics**) and adding per-command help (`npx skillops-cli <cmd> --help` / `npx skillops-cli help <cmd>`).
  - Added Levenshtein fuzzy command suggestion (`Did you mean 'install'?`) on unknown CLI commands, visual token budget progress bars on `list`, `route`/`recommend`, and `tokens`/`budget`, and an interactive **"Using Your Skills & Subagents"** guide on `sync`/`add`/`install`.

---

## [1.2.1] - 2026-11-03

### Added

- **Open-Source Community Health, Academic Citation & Contributor DX Standards (`Sprint 8 / Issue #120`):**
  - Added [`.github/SUPPORT.md`](./.github/SUPPORT.md), [`CITATION.cff`](./CITATION.cff) (enabling GitHub's native _Cite this repository_ BibTeX/APA button), [`.editorconfig`](./.editorconfig), and [`.nvmrc`](./.nvmrc) (`22`).
  - Upgraded [`CONTRIBUTING.md`](./CONTRIBUTING.md) for external open-source contributors with a **5-Minute Hybrid Executable Skill Authoring Cookbook**.
- **GitHub CodeQL SAST Security Workflow & OpenSSF Security Policy (`Sprint 8 / Issue #121`):**
  - Added [`.github/workflows/codeql.yml`](./.github/workflows/codeql.yml) performing automated static security analysis (`javascript-typescript` and `python`) on pushes to `master`, Pull Requests, and weekly schedules.
  - Updated [`.github/SECURITY.md`](./.github/SECURITY.md) with the OpenSSF `Supported Versions` matrix and 48-hour disclosure SLA.

---

## [1.2.0] - 2026-11-03

### Added

- **Universal MCP Server Registration (`npx skillops-cli@latest mcp-setup`) & `v1.2.0` Release (`Sprint 7 / Issue #114`):**
  - Added `setupMcpForHarnesses` and `formatMcpSetupReport` (`table`, `json`, `markdown`) in [`src/mcp/index.ts`](./src/mcp/index.ts) and wired `npx skillops-cli@latest mcp-setup` (`--targets all|auto|core|<list>`, `--dry-run`) in [`src/cli.ts`](./src/cli.ts) to idempotently register the `skillops` stdio MCP server across all 13 MCP-capable IDEs and CLI agents (`.mcp.json`, `.gemini/settings.json`, `.cursor/mcp.json`, `.codex/config.toml`, `.vscode/mcp.json`, `.roo/mcp.json`, `.kilocode/mcp.json`, `.zed/settings.json`, `.continue/mcpServers/skillops.yaml`, `.amp/settings.json`, `opencode.json`, `.kiro/settings/mcp.json`, `.amazonq/mcp.json`).
  - Added the `list_supported_harnesses` tool to the JSON-RPC 2.0 `stdio` MCP server in [`src/mcp/index.ts`](./src/mcp/index.ts) and bumped `SKILLOPS_VERSION` / `package.json` to `1.2.0`.
- **Top-20 Startup Token Tax Analyzer, Doctor Harness Detection & `npx skillops-cli@latest harnesses` (`Sprint 7 / Issue #113`):**
  - Expanded [`src/auditor/token_economy.ts`](./src/auditor/token_economy.ts) to inspect 22 always-on instruction files across all 20 AI coding agents (`.windsurfrules`, `.clinerules`, `.roorules`, `.kilocoderules`, `.rules`, `CONVENTIONS.md`, `.goosehints`, `.junie/guidelines.md`, `.windsurf/rules/*.md` with `trigger: always_on`, etc.) and 13 MCP configuration formats (JSON, `.codex/config.toml`, `.continue/mcpServers/*.yaml`, `.zed/settings.json`, `opencode.json`).
  - Added `detected_harnesses` to `DoctorReport`, implemented `inspectHarnesses` and `formatHarnessInspectionReport` in [`src/auditor/doctor.ts`](./src/auditor/doctor.ts), and wired `npx skillops-cli@latest harnesses` (`--format table|json|markdown`).
- **Native Multi-Harness Transpilers Across `sync`, `add`, `remove`, and `clean` for All 20 AI Agents (`Sprint 7 / Issue #112`):**
  - Expanded [`src/sync/adapters.ts`](./src/sync/adapters.ts) to transpile Hybrid Executable Skills (`SKILL.md` + `scripts/*.py`) and Context-Isolated Subagents into the native progressive-disclosure or scoped rule formats of all 20 AI coding agents (Windsurf `trigger: model_decision`, Cline/Roo/Kilo/Continue/Trae/AmazonQ `globs`, Kiro `inclusion: fileMatch`, OpenHands `triggers`, and managed index blocks in `AGENTS.md`, `CONVENTIONS.md`, `.rules`, `.goosehints`, and `.junie/guidelines.md`).
  - Added `--targets all|auto|core|<comma-separated>` resolution in [`src/cli.ts`](./src/cli.ts) and generalized `stripSkillOpsManagedBlock` for clean uninstalls across all 5 index-file harnesses.
- **Universal Top-20 `RuntimeTarget` Registry & Auto-Detection Matrix (`Sprint 7 / Issue #111`):**
  - Expanded `RuntimeTargetSchema` in [`src/models.ts`](./src/models.ts) from 5 to 20 AI coding agents (`claude`, `antigravity`, `cursor`, `codex`, `copilot`, `windsurf`, `cline`, `roocode`, `kilocode`, `zed`, `continue`, `aider`, `openhands`, `amp`, `opencode`, `goose`, `kiro`, `trae`, `junie`, `amazonq`) and added `RUNTIME_HARNESS_SPECS`, `detectInstalledHarnesses(repoPath)`, and `resolveTargetRuntimes(spec, repoPath)`.

---

## [1.1.0] - 2026-11-03

### Added

- **GitHub Actions Native Annotations (`--format github`) & Composite Action Summary (`Sprint 6 / Issue #105`):**
  - Added `--format github` output mode to `audit`, `tokens`, `eval`, `doctor`, and `status` in [`src/cli.ts`](./src/cli.ts), [`src/auditor/token_economy.ts`](./src/auditor/token_economy.ts), [`src/eval/index.ts`](./src/eval/index.ts), and [`src/auditor/doctor.ts`](./src/auditor/doctor.ts), emitting native `::error`, `::warning`, and `::notice` workflow commands.
  - Upgraded [`.github/actions/skillops-audit/action.yml`](./.github/actions/skillops-audit/action.yml) and [`.github/workflows/ai-ci.yml`](./.github/workflows/ai-ci.yml) with `tokens-check`, `step-summary`, and automatic Markdown reporting into `$GITHUB_STEP_SUMMARY`.
- **Environment Diagnostics & Lockfile Drift Auditor (`npx skillops-cli@latest doctor` & `status` — `Sprint 6 / Issue #104`):**
  - Added [`src/auditor/doctor.ts`](./src/auditor/doctor.ts) implementing `diagnoseRepository` and `formatDoctorReport` (`table`, `json`, `markdown`, `github`) to audit Node.js (`>= 20.0.0`), Python (`>= 3.12`), `.skillops.yml` schema validity, `.skillops-lock.json` SHA-256 artifact integrity (`healthy`, `drifted`, `missing`), and Startup Token Tax.
  - Exposed the `diagnose_repo` tool on the native JSON-RPC 2.0 `stdio` MCP server in [`src/mcp/index.ts`](./src/mcp/index.ts).
- **Multi-Runtime Lifecycle Uninstall & Clean Commands (`npx skillops-cli@latest remove` & `clean` — `Sprint 6 / Issue #103`):**
  - Added `removeSkillOrSubagent`, `cleanSyncedArtifacts`, and `stripCodexAgentsBlock` in [`src/sync/adapters.ts`](./src/sync/adapters.ts) with SHA-256 local drift protection, `--dry-run`, and `--force` flags.
- **Declarative `.skillops.yml` Auto-Loader & Validator (`Sprint 6 / Issue #102`):**
  - Added `SkillOpsConfigSchema` and `loadSkillOpsConfig(repoPath)` in [`src/models.ts`](./src/models.ts) and wired automatic configuration loading across `list`, `audit`, `tokens`, `route`, `sync`, `add`, `remove`, `clean`, and `doctor` in [`src/cli.ts`](./src/cli.ts) with strict precedence (`CLI Flags > .skillops.yml > Default Invariants`).

---

## [1.0.0] - 2026-10-30

### Added

- **Official NPM Package Configuration (`skillops-cli`) & Automated NPM Publish Workflow (`Sprint 5 / Issue #67`):**
  - Configured [`package.json`](./package.json) as `skillops-cli` (`v1.0.0`) exposing both `skillops-cli` and `skillops` binaries (`npx skillops-cli@latest <command>`), and added [`.github/workflows/npm-publish.yml`](./.github/workflows/npm-publish.yml) with NPM Provenance (`--provenance`).
  - Published [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md) documenting the `v1.0.0` Token Economy & Deterministic TDD Benchmark Showcase (`95.53%` Startup Token Tax reduction, `10/10 CERTIFIED_IMPROVEMENT` skills, `+39.1%` mean pass-rate lift, `-51.05%` mean task token reduction, `max pairwise cosine = 0.0661 < 0.58`).
- **Track 2 & Track 3 Surgical Engineering & Security Skills (`Sprint 5 / Issue #66`):**
  - Added [`catalog/python-backend/concurrency-race-detector/SKILL.md`](./catalog/python-backend/concurrency-race-detector/SKILL.md) (`scripts/event_loop_blocking_scanner.py`), [`catalog/arch-quality/bug-reproducer-tdd/SKILL.md`](./catalog/arch-quality/bug-reproducer-tdd/SKILL.md) (`scripts/repro_harness_check.py`), and [`catalog/arch-quality/security-sast-gate/SKILL.md`](./catalog/arch-quality/security-sast-gate/SKILL.md) (`scripts/owasp_ast_scanner.py`) with `evals/evals.json` and `evals/benchmark.json`.
- **Track 1 High-End Token Economy & AI Harness Skills (`Sprint 5 / Issue #65`):**
  - Added [`catalog/ai-engineering/context-pruner-advisor/SKILL.md`](./catalog/ai-engineering/context-pruner-advisor/SKILL.md) (`scripts/context_pruner.py`), [`catalog/ai-engineering/agent-harness-auditor/SKILL.md`](./catalog/ai-engineering/agent-harness-auditor/SKILL.md) (`scripts/harness_linter.py`), and [`catalog/ai-engineering/prompt-red-teaming/SKILL.md`](./catalog/ai-engineering/prompt-red-teaming/SKILL.md) (`scripts/injection_scanner.py`) alongside [`catalog/ai-engineering/mcp-architect/SKILL.md`](./catalog/ai-engineering/mcp-architect/SKILL.md), each with deterministic `evals/evals.json` and `evals/benchmark.json` suites (`CERTIFIED_IMPROVEMENT`).
- **5 Elite Context-Isolated Subagents in `catalog/subagents/` (`Sprint 5 / Issue #64`):**
  - Added [`catalog/subagents/context-scout/SUBAGENT.md`](./catalog/subagents/context-scout/SUBAGENT.md), [`catalog/subagents/token-budget-governor/SUBAGENT.md`](./catalog/subagents/token-budget-governor/SUBAGENT.md), [`catalog/subagents/blast-radius-auditor/SUBAGENT.md`](./catalog/subagents/blast-radius-auditor/SUBAGENT.md), [`catalog/subagents/red-team-breaker/SUBAGENT.md`](./catalog/subagents/red-team-breaker/SUBAGENT.md), and [`catalog/subagents/tdd-reproducer-agent/SUBAGENT.md`](./catalog/subagents/tdd-reproducer-agent/SUBAGENT.md) enforcing `INV-SKILL-04` (`max_output_tokens <= 400`, explicit least-privilege tools, and isolated exploration contracts).

### Changed

- **NPX DevOps, Governance & Token Economy Alignment (`Sprint 4 / v0.5.0`):**
  - Aligned [`.github/CODEOWNERS`](./.github/CODEOWNERS), [`.github/dependabot.yml`](./.github/dependabot.yml), [`.github/release-drafter.yml`](./.github/release-drafter.yml), [`.github/SECURITY.md`](./.github/SECURITY.md), [`.github/labeler.yml`](./.github/labeler.yml), [`.github/workflows/pr-governance.yml`](./.github/workflows/pr-governance.yml), [`.github/workflows/ai-ci.yml`](./.github/workflows/ai-ci.yml), [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md), [`.github/ISSUE_TEMPLATE/`](./.github/ISSUE_TEMPLATE/), [`.github/copilot-instructions.md`](./.github/copilot-instructions.md), [`.github/agents/*.agent.md`](./.github/agents/), [`.gitattributes`](./.gitattributes), [`.gitignore`](./.gitignore), and [`.skillops.yml`](./.skillops.yml) with the Node.js 20+ / TypeScript `npx skillops@latest` architecture.
  - Optimized [`AGENTS.md`](./AGENTS.md) (`<= 600 tokens`) and subagent frontmatters (`max_output_tokens <= 400`) so `npx skillops@latest tokens --strict` passes with **0 hotspots**.
  - Updated [`SKILL_CONTRACT.md`](./SKILL_CONTRACT.md), [`CONTRIBUTING.md`](./CONTRIBUTING.md), [`README.md`](./README.md), [`docs/architecture/README.md`](./docs/architecture/README.md), and [`docs/architecture/adr/`](./docs/architecture/adr/) (`ADR-0001` through `ADR-0004`) to reflect the `npx skillops@latest` engine.

### Removed

- Removed obsolete pre-NPX roadmap (`docs/SKILLOPS_IMPROVEMENT_ROADMAP.md`) and renamed `ADR-0004` to [`docs/architecture/adr/0004-zero-api-tdd-evaluation-and-stdio-mcp.md`](./docs/architecture/adr/0004-zero-api-tdd-evaluation-and-stdio-mcp.md).

### Fixed

- **Cross-Platform Windows/Linux CLI Direct Invocation (`src/cli.ts`):**
  - Fixed `isDirectCliInvocation()` in [`src/cli.ts`](./src/cli.ts) using `pathToFileURL` and `fs.realpathSync` so `node dist/cli.js` and `npx skillops` execute reliably across Windows, macOS, and Linux.

---

## [0.5.0] - 2026-10-30

### Added

- **Complete `npx skillops@latest` CLI, Deterministic TDD Eval Runner & Stdio MCP Server (`Sprint 4 / Issue #62`):**
  - Added [`src/eval/index.ts`](./src/eval/index.ts) implementing `evaluateSkillDirectory`, `evaluateCatalog`, and `formatEvalSummary` (`table`, `json`, `markdown`, `html`) enforcing `INV-SKILL-05` (`with_skill` vs `without_skill` pass-rate lift and token reduction).
  - Added [`src/mcp/index.ts`](./src/mcp/index.ts) and [`src/mcp/server.ts`](./src/mcp/server.ts) implementing a native JSON-RPC 2.0 `stdio` Model Context Protocol server exposing `audit_catalog`, `analyze_repo_tokens`, `route_repo_skills`, `run_skill_script`, `get_skill_benchmark`, and `list_catalog_items` with zero stdout pollution.
  - Completed [`src/cli.ts`](./src/cli.ts) (`init`, `list`, `add`, `tokens`, `audit`, `route`, `sync`, `eval`, `mcp`), added [`tests/cli_eval_mcp.test.ts`](./tests/cli_eval_mcp.test.ts), and unified [`.github/workflows/ai-ci.yml`](./.github/workflows/ai-ci.yml) on the Node.js 20 & 22 NPX QA matrix.
- **NPX Context-Aware Router & Multi-Runtime Skill/Subagent Transpiler (`Sprint 4 / Issue #61`):**
  - Added [`src/router/fingerprinter.ts`](./src/router/fingerprinter.ts), [`src/router/bundle_compiler.ts`](./src/router/bundle_compiler.ts), and [`src/router/index.ts`](./src/router/index.ts) implementing deterministic `RepoFingerprinter`, `compileSkillBundle`, and `routeRepository` (`<= 12` skills, `<= 1,500` L1 tokens, `< 0.78` cosine similarity + matched Subagents).
  - Added [`src/sync/adapters.ts`](./src/sync/adapters.ts) and [`src/sync/index.ts`](./src/sync/index.ts) implementing `syncRepository`, `addSkillOrSubagent`, and `renderCodexAgentsIndex` across **Claude Code**, **Antigravity / Gemini CLI**, **Cursor**, **OpenAI Codex CLI**, and **GitHub Copilot** for both **Skills** and **Subagents**, backed by `.skillops-lock.json` SHA-256 drift protection.
  - Wired `route`, `sync`, and `add` commands in [`src/cli.ts`](./src/cli.ts) and added [`tests/router_sync.test.ts`](./tests/router_sync.test.ts).
- **Repository Token Economy & Startup Context Tax Analyzer (`Sprint 4 / Issue #60`):**
  - Added [`src/auditor/token_economy.ts`](./src/auditor/token_economy.ts) implementing `analyzeRepoTokenEconomy` and `formatTokenEconomyReport` (`table`, `json`, `markdown`) to audit always-on Startup Token Tax (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursor/rules/*.mdc`, `.mcp.json`) and quantify Progressive Disclosure + Context-Isolated Subagent savings (`>= 75%` token reduction).
  - Wired `npx skillops@latest tokens` in [`src/cli.ts`](./src/cli.ts) and added [`tests/token_economy.test.ts`](./tests/token_economy.test.ts).
- **Node.js 20+ / TypeScript NPX Package Architecture, Zod Contracts (Skills + Subagents) & Zero-API Collision/Budget Auditor (`Sprint 4 / Issue #59`):**
  - Added [`package.json`](./package.json), [`tsconfig.json`](./tsconfig.json), [`tsup.config.ts`](./tsup.config.ts), and [`vitest.config.ts`](./vitest.config.ts) configuring the **`npx skillops@latest`** binary (`dist/cli.js`) and ESM library (`dist/index.js`) with strict TypeScript (`strict: true`, `noUncheckedIndexedAccess: true`) and zero external API dependencies (`zod` + `yaml`).
  - Added [`src/models.ts`](./src/models.ts), [`src/auditor/parser.ts`](./src/auditor/parser.ts), [`src/auditor/token_budget.ts`](./src/auditor/token_budget.ts), [`src/auditor/collision.ts`](./src/auditor/collision.ts), [`src/auditor/index.ts`](./src/auditor/index.ts), [`src/index.ts`](./src/index.ts), and [`tests/npx_core.test.ts`](./tests/npx_core.test.ts).
- **Initial Reference Hybrid Executable Skills (`catalog/`):**
  - Added [`catalog/ai-engineering/mcp-architect/SKILL.md`](./catalog/ai-engineering/mcp-architect/SKILL.md), [`catalog/python-backend/fastapi-production/SKILL.md`](./catalog/python-backend/fastapi-production/SKILL.md), [`catalog/python-backend/postgres-query-doctor/SKILL.md`](./catalog/python-backend/postgres-query-doctor/SKILL.md), and [`catalog/arch-quality/ast-blast-radius/SKILL.md`](./catalog/arch-quality/ast-blast-radius/SKILL.md).
