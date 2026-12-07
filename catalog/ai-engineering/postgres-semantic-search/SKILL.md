---
name: "postgres-semantic-search"
description: "Use when implementing, tuning, or auditing PostgreSQL semantic and hybrid search pipelines with pgvector, full-text search, trigram matching, ParadeDB BM25, and cross-encoder reranking. Do not trigger for standard relational database migrations, basic CRUD queries, Redis caching, or general Supabase Row Level Security configurations."
version: "1.0.0"
track: "ai-engineering"
tags: ["postgres", "pgvector", "semantic-search", "rag", "hybrid-search", "embeddings", "reranking"]
routing_signals:
  languages: ["sql", "python", "typescript"]
  dependencies_any: ["pgvector", "psycopg2", "asyncpg", "@supabase/supabase-js", "drizzle-orm"]
  negative_triggers:
    - "Do not trigger for standard relational database migrations, basic CRUD queries, Redis caching, or general Supabase Row Level Security configurations."
entrypoints:
  scripts:
    - path: "scripts/audit_postgres_search.py"
      description: "Deterministic AST and SQL auditor checking for missing HNSW iterative scanning, uncast JS vector arrays, distance CTE placement, and tsquery syntax traps."
---

# PostgreSQL Semantic Search

Decisions, measured findings and silent failure modes for search built on Postgres, plus tested SQL building blocks in `scripts/`.

## Level 3 Tool Execution

Audit SQL migrations, queries, and client code for silent vector search failure modes:

```bash
# Scan current repository for uncast vectors, missing iterative scan, and tsquery traps
python catalog/ai-engineering/postgres-semantic-search/scripts/audit_postgres_search.py \
  --path . \
  --json

# List bundled SQL building block recipes
python catalog/ai-engineering/postgres-semantic-search/scripts/audit_postgres_search.py \
  --list-sql
```

## Build Order

1. Look at what users actually type: identifiers, codes, one-to-three-word terms, full questions.
2. Start with the simplest retrieval suited to those queries: keyword lookup or vector search. For approximate vector search, keep exact vector search as the recall baseline.
3. Build two eval sets, long questions and short terms, before tuning (`references/evaluation.md`).
4. Add another arm and fuse with Reciprocal Rank Fusion (RRF) only where it improves the baseline (`references/hybrid-search.md`).
5. Add a reranker last, over the head of a good shortlist (`references/reranking.md`).

## Architectural Decisions

- **Column type by dimensions**: `vector(N)` indexes up to 2,000; up to 4,000 index a `halfvec` cast; above that, binary quantization or Matryoshka truncation.
- **HNSW by default**: IVFFlat when memory or build time rules HNSW out. Always measure recall and latency against exact search.
- **Hybrid when users type both questions and terms**: Keyword alone is weak on long questions; vector alone is weak on short codes/exact terms; hybrid ties or leads on both.
- **BM25 availability**: Managed hosts differ (Neon removed `pg_search`). Plain FTS with `ts_rank_cd` and `prefix_tsquery` is often sufficient.

## Silent Failures (Check with `audit_postgres_search.py`)

These return fewer rows, zero rows or degraded results without throwing an SQL error.

### pgvector (`references/pgvector.md`)
- **Without iterative scanning, HNSW results are limited by `hnsw.ef_search`** (default 40). A larger `LIMIT` or selective `WHERE` silently returns fewer rows. Enable `SET hnsw.iterative_scan = on;`.
- **A distance threshold goes outside a `MATERIALIZED` CTE**, other filters inside it.
- **`SET` is per connection.** Behind a transaction pooler (PgBouncer) use `SET LOCAL` in the same transaction, or a function-level `SET`.
- **Clients mangle JS arrays**: node-postgres sends `{0.1,0.2}` and Drizzle's `sql` template expands an array into `($1, $2, ...)`; vector input rejects both. Send `JSON.stringify(embedding)` and cast with `::vector`.

### Keyword & FTS (`references/keyword-search.md`)
- **`plainto_tsquery` ANDs bare terms**: Long questions match nothing. For plain-input retrieval, use OR with `ts_rank_cd`.
- **`unaccent` merges distinct words** in inflected or accented languages. Fold only decorative accents inside a text search configuration.
- **A generated `tsvector` column can silently become NULL** after an ORM migration. Check NULL counts and verify keyword-only results.
- **Prefix matching** must OR-join terms and expand hyphenated tokens (`scripts/prefix_tsquery.sql`).

## Non-English and Chunking

- **Cap chunks with the selected embedding model's tokenizer and input limit.** Ratios vary by language: Finnish and non-Latin scripts run ~2.5 chars per token vs 4+ in English; an English character cap can cause endpoint rejections.
- **Off-language queries**: Translate into a complete sentence, not a keyword list, before embedding.
- **Synonym expansion**: Multi-word expansions enter `tsquery` as independent words, allowing generic terms to dominate ranking.

## Reranking (`references/reranking.md`)

- **Start by reranking only the top 5 of a ~30-candidate shortlist.** Cross-encoders score "mentions X" rather than "is about X" and can displace relevant short terms.
- **Choose by deployment environment**: On 2-core CPU, ~120M cross-encoder adds ~0.3s. On GPU, use Qwen3-Reranker-8B or hosted endpoints.

## Bundled SQL Building Blocks (`scripts/`)

| File | Functions / Purpose |
| --- | --- |
| `scripts/setup.sql` | Base extensions (`vector`, `pg_trgm`) and sample schema |
| `scripts/indexes.sql` | HNSW vector indexes, GIN trigram indexes, and FTS indexes |
| `scripts/semantic_search.sql` | `match_documents`, `match_documents_filtered`, `match_chunks` |
| `scripts/hybrid_search_fts.sql` | `hybrid_search_fts` combining pgvector and standard PostgreSQL FTS via RRF |
| `scripts/hybrid_search_bm25.sql` | `hybrid_search_bm25` using ParadeDB `pg_search` |
| `scripts/fuzzy_search.sql` | `fuzzy_search_trigram`, `autocomplete_search`, hybrid fuzzy-semantic |
| `scripts/prefix_tsquery.sql` | `prefix_tsquery` handling prefix wildcards for user search inputs |

### TypeScript / Client Invocation Pattern

```typescript
// Supabase RPC binding
const { data, error } = await supabase.rpc('hybrid_search_fts', {
  query_embedding: embedding, // number[]
  query_text: userQuery,
  match_count: 10,
  fts_language: 'simple',
});

// Drizzle / node-postgres: serialize JSON and cast explicitly
await db.execute(sql`SELECT * FROM match_documents(${JSON.stringify(embedding)}::vector, NULL, 10)`);
```

## References

- `references/pgvector.md`: Types, dimension limits, HNSW tuning, planner choice, filters, operators.
- `references/keyword-search.md`: tsquery parsing, language configs, dead keyword arms, prefix matching, trigrams.
- `references/hybrid-search.md`: Reciprocal rank fusion, transcripts, chunking, off-language queries.
- `references/reranking.md`: Candidate depth, cross-encoder selection, hardware latencies.
- `references/evaluation.md`: Eval sets, Hit@K, MRR, NDCG, noise and baseline verification.
