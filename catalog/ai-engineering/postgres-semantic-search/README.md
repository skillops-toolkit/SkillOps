# PostgreSQL Semantic Search (`postgres-semantic-search`)

> **Track:** `ai-engineering`  
> **Status:** Hybrid Executable Skill with 28-Agent Transpiler Support  
> **Transpiler Targets:** Claude Code, Cursor, GitHub Copilot, Google Antigravity, Windsurf, Codex, Gemini CLI & 21 more.

---

## Overview

`postgres-semantic-search` is an enterprise-grade retrieval engineering skill for PostgreSQL. It covers end-to-end design, tuning, and debugging of semantic and hybrid retrieval systems powered by `pgvector`, Full-Text Search (FTS), trigram matching (`pg_trgm`), ParadeDB BM25 (`pg_search`), and cross-encoder reranking.

It protects against silent search failure modes where queries return empty sets, truncated results, or degraded relevance without raising SQL runtime errors.

## Key Capabilities

- **pgvector Index Optimization:** HNSW vs IVFFlat tuning, iterative scan configuration (`hnsw.iterative_scan = on`), memory bounds, and distance operator choice (`<->` L2 distance, `<#>` negative dot product, `<=>` cosine distance).
- **Hybrid Fusion via RRF:** Reciprocal Rank Fusion (RRF) combining dense vector similarity with lexical BM25/FTS text ranking.
- **Client & Migration Hygiene:** Prevention of JS array mangling in node-postgres and Drizzle via JSON serialization and explicit `::vector` casting.
- **Deterministic SQL Auditor:** Out-of-context Python companion tool (`scripts/audit_postgres_search.py`) detecting silent query traps across SQL migrations and TypeScript codebase.
- **Battle-Tested SQL Recipes:** 7 modular SQL building blocks for extensions, indexing, chunking, filtering, and hybrid fusion.

## Components

- **`SKILL.md`**: Canonical SkillOps contract and decision matrix (<= 250 lines).
- **`scripts/audit_postgres_search.py`**: Deterministic CLI auditor conforming to `ScriptOutputSchema` (`--path . --json`).
- **`scripts/*.sql`**: 7 ready-to-use SQL recipes:
  - `setup.sql`: Base extensions and sample tables.
  - `indexes.sql`: HNSW vector, trigram, and FTS indexes.
  - `semantic_search.sql`: Top-K and metadata-filtered vector match functions.
  - `hybrid_search_fts.sql`: Hybrid retrieval combining pgvector and PostgreSQL FTS.
  - `hybrid_search_bm25.sql`: Hybrid retrieval with ParadeDB BM25.
  - `fuzzy_search.sql`: Trigram similarity and autocomplete search.
  - `prefix_tsquery.sql`: Multi-term prefix queries for search bars.
- **`references/*.md`**: 5 in-depth technical references:
  - `pgvector.md`: Types, dimensions, planner choices, and connection poolers.
  - `keyword-search.md`: tsquery parsing, accented languages, and stemmers.
  - `hybrid-search.md`: Fusion formulas, transcripts, and chunking heuristics.
  - `reranking.md`: Cross-encoder selection, shortlist depth, and latency profiles.
  - `evaluation.md`: Benchmark datasets, Hit@K, MRR, and measurement traps.
- **`evals/`**: TDD evaluation suite (`evals.json`) and certified benchmark report (`benchmark.json`).
