# Threat Automation — Implementation Plan

> **AI-Agnostic Detection Engineering Pipeline**  
> Aligned with the architecture diagram: Gemma 4 E4B (context/orchestration) + Phi-4 (logic/reasoning), with interchangeable models per role.

| Document | Purpose |
|----------|---------|
| [ARCHITECTURE.md](./ARCHITECTURE.md) | Design principles and extension points |
| [CONFIGURATION.md](./CONFIGURATION.md) | Environment and YAML reference |
| **This document** | Phased delivery plan from foundation → production |

---

## 1. Executive summary

### 1.1 Current state (Phase 1 — complete)

| Area | Status |
|------|--------|
| Repository structure | ✅ All modules, `__init__.py`, stubs |
| Base abstractions (ABCs) | ✅ Per pipeline stage |
| Configuration templates | ✅ `config.yaml.example`, `.env.example` |
| Logging | ✅ JSON/text via `utils/logging.py` |
| Docker foundation | ✅ `docker/Dockerfile` |
| Model registry (config-driven) | ✅ `models/registry.py` |
| Pipeline logic | ❌ Not implemented (by design) |
| LLM HTTP clients | ❌ Stubs only |
| RSS / rules / validation | ❌ Stubs only |

### 1.2 Target state

End-to-end pipeline:

```
RSS feeds → ingestion → relevance → detection → validation → outputs
                                      ↑              ↓
                              feedback_loop ←── (invalid)
```

**Outcomes**

- **Valid rules** → production-ready artifacts, SOC export, SIEM integration (`outputs/`)
- **Invalid rules** → feedback loop → refined prompts / variants → re-run detection + validation

### 1.3 Design constraints (non-negotiable)

1. **Modular** — One package per stage; no monolithic scripts.
2. **AI-agnostic** — All LLM access via `BaseLLMClient`; models resolved by `ModelRole` + config.
3. **Config-driven** — Swap Gemma → Qwen, Phi-4 → DeepSeek without code changes.
4. **Contract-first** — Stages exchange Pydantic models from `schemas/`.
5. **Production-oriented** — Structured logging, Docker, future Kubernetes deployment.

---

## 2. Architecture mapping

### 2.1 Diagram → repository

| Pipeline step | Primary model | Repository module | Key scaffold |
|---------------|---------------|-------------------|--------------|
| **Step 1** — RSS ingestion | Gemma 4 E4B | `ingestion/` | `RSSIngestor`, `BaseIngestor` |
| **Step 2** — Relevance filtering | Gemma 4 E4B | `relevance_engine/` | `RelevanceFilter`, `BaseRelevanceFilter` |
| **Step 3** — Detection rule engine | Phi-4 | `detection_engine/` | `SigmaGenerator`, `BaseDetectionGenerator` |
| **Step 4** — Validation pipeline | Phi-4 | `validation_pipeline/` | `SchemaValidator`, `BaseValidator` |
| Valid rules → production | — | `outputs/` | Runtime artifacts (gitignored) |
| Invalid → feedback | Gemma + Phi-4 | `feedback_loop/`, `prompts/` | `FeedbackHandler` |
| Coordinator | Gemma 4 E4B | `orchestration/` | `ThreatPipeline` |
| LLM layer | Configurable | `models/` | Registry, Ollama/vLLM clients |
| Data contracts | — | `schemas/` | `ThreatItem`, `DetectionRule` |

### 2.2 Data flow

```mermaid
flowchart LR
  subgraph gemma [Gemma 4 E4B — context / orchestration]
    S1[Step 1: RSS Ingestion]
    S2[Step 2: Relevance Filtering]
    ORCH[orchestration]
  end

  subgraph phi [Phi-4 — logic / reasoning]
    S3[Step 3: Detection Rule Engine]
    S4[Step 4: Validation Pipeline]
  end

  S1 --> S2 --> S3 --> S4
  S4 -->|valid| OUT[outputs / SOC / SIEM]
  S4 -->|invalid| FB[feedback_loop + prompts]
  FB --> S3
  ORCH -.-> S1 & S2 & S3 & S4
```

### 2.3 Model rationale

| Model | Role in pipeline | Strengths |
|-------|------------------|-----------|
| **Gemma 4 E4B** | Ingestion, relevance, orchestration | Long context (128K–256K), summarization, filtering, cost-efficient intelligence work |
| **Phi-4** | Detection generation, validation / judge | Strong reasoning, code/logic, deterministic rule output |

### 2.4 AI-agnostic model roles (config)

| Capability | Config role | Default | Swappable examples |
|------------|-------------|---------|-------------------|
| Context / ingestion | `ingestion` | gemma-4-e4b | Qwen, Llama, Mistral |
| Relevance filtering | `relevance` | gemma-4-e4b | Qwen, Mixtral, Llama |
| Orchestration | `orchestration` | gemma-4-e4b | Same family as ingestion |
| Rule generation | `detection` | phi-4 | Kimi, Qwen, DeepSeek |
| Validation / judge | `validation` | phi-4 | DeepSeek, Mistral |
| Embeddings (dedup / similarity) | `embeddings` *(add in Phase 8)* | bge-small | nomic-embed, E5, all-MiniLM |

**Rule:** Application code calls `get_model_for_role(ModelRole.*)` only — never hardcode model names in business modules.

---

## 3. Cross-cutting foundation

Complete these before or in parallel with early pipeline stages. They unblock all AI-powered steps.

| ID | Work item | Location | Priority |
|----|-----------|----------|----------|
| **CC-A** | Implement `OllamaClient.generate()` and `health_check()` | `models/ollama_client.py` | P0 |
| **CC-B** | Implement `VLLMClient.generate()` (OpenAI-compatible API) | `models/vllm_client.py` | P0 |
| **CC-C** | Prompt loader with versioning | `utils/`, `prompts/` | P0 |
| **CC-D** | Extend Pydantic schemas for handoffs | `schemas/` | P0 |
| **CC-E** | Prompt templates per stage | `prompts/{ingestion,relevance,detection,validation,feedback}/` | P1 |
| **CC-F** | Embeddings client + dedup assist | `models/`, `utils/` | P2 (Phase 8) |

### 3.1 Schema extensions (planned)

| Model | Additional fields (planned) |
|-------|----------------------------|
| `ThreatItem` | `content`, `dedupe_hash`, `metadata`, `mitre_hints[]`, `relevance_score`, `category` |
| `DetectionRule` | `format` (sigma/kql/spl), `variants[]`, `attack_mapping[]`, `logic_json` |
| `ValidationResult` | `verdict` (pass/fail), `issues[]`, `noise_score`, `hallucination_flags[]` |
| `PipelineRun` *(new)* | `run_id`, timestamps, per-stage status, artifact paths |

### 3.2 Prompt inventory (planned)

| Path | Purpose |
|------|---------|
| `prompts/ingestion/normalize.txt` | Extract + normalize article → `ThreatItem` |
| `prompts/relevance/score.txt` | Relevance score, category, MITRE hints |
| `prompts/detection/sigma_generate.txt` | Sigma rule + structured JSON |
| `prompts/detection/kql_generate.txt` | KQL variant |
| `prompts/detection/spl_generate.txt` | SPL variant |
| `prompts/validation/rule_review.txt` | Pass/fail judge + issue list |
| `prompts/feedback/refine.txt` | Refine failed rules before retry |

---

## 4. Phased delivery

### Dependency graph

```
Phase 1 ✅ Foundation (complete)
    │
    ▼
Phase 2 — LLM infrastructure + orchestration skeleton
    │
    ▼
Phase 3 — Step 1: RSS ingestion (Gemma)
    │
    ▼
Phase 4 — Step 2: Relevance filtering (Gemma)
    │
    ▼
Phase 5 — Step 3: Detection rule engine (Phi-4)
    │
    ▼
Phase 6 — Step 4: Validation pipeline (Phi-4)
    │
    ▼
Phase 7 — Feedback loop + exports (Gemma + Phi-4)
    │
    ▼
Phase 8 — Platform hardening (K8s, embeddings, CI)
```

Build Phases 3–6 **vertically** (thin end-to-end slice + tests) before expanding formats and advanced feedback.

---

### Phase 1 — Enterprise repository structure ✅

**Status:** Complete

| Deliverable | Location |
|-------------|----------|
| Package layout + ABCs | All top-level modules |
| README, requirements, .gitignore | Repository root |
| Config / env templates | `configs/`, `.env.example` |
| Logging | `utils/logging.py` |
| Docker image | `docker/Dockerfile` |
| Foundation tests | `tests/test_foundation.py` |

**Exit criteria:** `pytest` passes; imports resolve; no live pipeline execution.

---

### Phase 2 — LLM infrastructure & orchestration skeleton

**Aligns with:** Model-agnostic design + orchestration box in diagram

| # | Task | Module / files |
|---|------|----------------|
| 2.1 | Implement Ollama HTTP client (`/api/generate` or chat API) | `models/ollama_client.py` |
| 2.2 | Implement vLLM OpenAI-compatible client | `models/vllm_client.py` |
| 2.3 | Prompt loader (read template + inject variables) | `utils/prompt_loader.py` |
| 2.4 | Wire `ThreatPipeline.run()` — call stages in order | `orchestration/pipeline.py` |
| 2.5 | Pipeline run metadata + `outputs/runs/` | `orchestration/`, `outputs/` |
| 2.6 | `main.py` — bootstrap + execute pipeline | `main.py` |
| 2.7 | Mock LLM client for unit tests | `tests/fixtures/mock_llm.py` |

**Exit criteria**

- [ ] `python main.py` executes all four stages end-to-end (mock or local LLM)
- [ ] Structured logs include `component`, `pipeline`, `stage`
- [ ] Model names resolved only via `ModelRegistry`

---

### Phase 3 — Step 1: RSS ingestion (Gemma 4 E4B)

**Diagram tasks:** Ingest RSS → extract content → dedupe → normalize → extract metadata

| # | Task | Module / files |
|---|------|----------------|
| 3.1 | Fetch and parse RSS/Atom feeds | `ingestion/rss_ingestor.py` |
| 3.2 | HTML / article content extraction | `ingestion/content_extractor.py` |
| 3.3 | Deduplication (hash / URL index) | `ingestion/dedup.py` |
| 3.4 | LLM normalization via Gemma | `prompts/ingestion/normalize.txt` |
| 3.5 | Config: `ingestion.rss.feed_urls`, poll interval | `configs/config.yaml.example` |
| 3.6 | Persist ingested items | `outputs/ingested/` |

**Exit criteria**

- [ ] Two or more RSS URLs produce normalized, deduplicated `ThreatItem` list
- [ ] Duplicates skipped on subsequent runs
- [ ] Artifacts written under `outputs/ingested/`

---

### Phase 4 — Step 2: Relevance filtering (Gemma 4 E4B)

**Diagram tasks:** Score relevance → categorize → MITRE hints → drop low-value → prioritize

| # | Task | Module / files |
|---|------|----------------|
| 4.1 | LLM relevance scoring | `relevance_engine/relevance_filter.py` |
| 4.2 | Threat categorization + MITRE technique hints | Extend `ThreatItem`, `prompts/relevance/score.txt` |
| 4.3 | Threshold gate (`min_score` from config) | `relevance_engine/relevance_filter.py` |
| 4.4 | Prioritization (sort by score, batch cap) | `relevance_engine/` |
| 4.5 | Persist filtered set | `outputs/relevant/` |

**Exit criteria**

- [ ] Input N threats → output M where `M ≤ N` and all `score >= min_score`
- [ ] Each retained item has `relevance_score`, `category`, `mitre_hints`
- [ ] Low-value items excluded per configuration

---

### Phase 5 — Step 3: Detection rule engine (Phi-4)

**Diagram tasks:** Generate Sigma/KQL/SPL → variants → detection logic → ATT&CK mapping → structured JSON

| # | Task | Module / files |
|---|------|----------------|
| 5.1 | Sigma generation (primary) | `detection_engine/sigma_generator.py` |
| 5.2 | KQL generator | `detection_engine/kql_generator.py` |
| 5.3 | SPL generator | `detection_engine/spl_generator.py` |
| 5.4 | Rule variants per threat (`max_variants` config) | `detection_engine/` |
| 5.5 | Parse LLM JSON → `DetectionRule` + `logic_json` | `schemas/detection.py` |
| 5.6 | Prompts per format | `prompts/detection/*.txt` |
| 5.7 | Persist rules | `outputs/rules/` |

**Exit criteria**

- [ ] One relevant `ThreatItem` produces one or more `DetectionRule` records
- [ ] Output includes ATT&CK mapping and structured `logic_json`
- [ ] Artifacts under `outputs/rules/` (JSON + raw rule text)

---

### Phase 6 — Step 4: Validation pipeline (Phi-4)

**Diagram tasks:** Validate logic → syntax/structure → ATT&CK mapping → hallucination check → pass/fail judge

| # | Task | Module / files |
|---|------|----------------|
| 6.1 | Syntax / schema validation | `validation_pipeline/schema_validator.py` |
| 6.2 | Detection logic validation (LLM) | `validation_pipeline/logic_validator.py` |
| 6.3 | ATT&CK mapping consistency | `validation_pipeline/attack_validator.py` |
| 6.4 | Hallucination / noise detection | `validation_pipeline/logic_validator.py` |
| 6.5 | Composite judge (single verdict) | `validation_pipeline/pipeline_validator.py` |
| 6.6 | Route valid vs invalid | `orchestration/pipeline.py` |
| 6.7 | Persist validation results | `outputs/validated/`, `outputs/invalid/` |

**Exit criteria**

- [ ] Every rule receives `ValidationResult` with `verdict` (pass/fail) and `issues[]`
- [ ] Valid rules marked production-ready
- [ ] Invalid rules routed to feedback path (Phase 7)

---

### Phase 7 — Feedback loop & production export

**Diagram:** Valid → SOC/SIEM; invalid → feedback (Gemma + Phi-4) → re-run Step 3

| # | Task | Module / files |
|---|------|----------------|
| 7.1 | Record failure reasons + context | `feedback_loop/feedback_handler.py` |
| 7.2 | Prompt refinement / variant generation | `prompts/feedback/refine.txt` |
| 7.3 | Orchestration retry (max attempts config) | `orchestration/pipeline.py` |
| 7.4 | Export valid Sigma YAML + manifest | `utils/exporters.py`, `outputs/exports/` |
| 7.5 | SIEM integration bundle format | `outputs/exports/siem/` |
| 7.6 | Prompt version tracking per rule | `feedback_loop/`, logs |

**Exit criteria**

- [ ] Failed validation triggers at least one refinement cycle
- [ ] Valid rules exportable as SOC/SIEM-ready files
- [ ] Feedback reduces repeat failures (measurable in test fixtures)

---

### Phase 8 — Platform hardening (optional, recommended)

**Aligns with:** Modular, scalable, vendor-independent footer on diagram

| # | Area | Work |
|---|------|------|
| 8.1 | Embeddings | Dedup + similarity; add `embeddings` to model config |
| 8.2 | Scheduling | CronJob / worker mode for `main.py` |
| 8.3 | Observability | Per-stage counters, run tracing |
| 8.4 | Security | Secrets via env; audit `.gitignore` |
| 8.5 | CI/CD | pytest, ruff, Docker build on PR |
| 8.6 | Model swap verification | Same fixtures with alternate models via config only |
| 8.7 | Kubernetes | Deployment manifests, health probes, ConfigMaps |

**Exit criteria**

- [ ] CI green on every PR
- [ ] Optional integration test against local Ollama (marked slow)
- [ ] Documented K8s deployment path

---

## 5. Five-step program alignment

If delivery is tracked as five user-facing steps:

| Program step | Implementation phases | Focus |
|--------------|----------------------|--------|
| **Step 1** | Phase 1 ✅ | Repository foundation |
| **Step 2** | Phases 2–3 | LLM layer + RSS ingestion |
| **Step 3** | Phase 4 | Relevance filtering |
| **Step 4** | Phases 5–6 | Detection + validation |
| **Step 5** | Phases 7–8 | Feedback, exports, production hardening |

---

## 6. Testing strategy

| Phase | Test type | Scope |
|-------|-----------|--------|
| 1 | Unit | Schemas, registry, empty-content validator |
| 2 | Unit + integration | Mock LLM, pipeline order, config load |
| 3 | Unit + fixtures | RSS XML samples, dedup, `ThreatItem` validation |
| 4 | Unit | Score threshold, filter behavior |
| 5 | Golden files | Rule JSON parsing, multi-format output |
| 6 | Golden files | Pass/fail on known good/bad Sigma samples |
| 7 | Integration | Feedback retry, export directory layout |
| 8 | E2E (optional) | Full pipeline against local Ollama (`@pytest.mark.slow`) |

**Conventions**

- Fast tests: no network, use `MockLLMClient`
- Integration tests: `tests/integration/`
- Fixtures: `tests/fixtures/`

---

## 7. Outputs directory layout (planned)

```
outputs/
├── runs/           # Pipeline run metadata (JSON)
├── ingested/       # Phase 3 — normalized threats
├── relevant/       # Phase 4 — post-filter threats
├── rules/          # Phase 5 — generated detection rules
├── validated/      # Phase 6 — passed validation
├── invalid/        # Phase 6 — failed validation
└── exports/
    ├── sigma/      # Phase 7 — YAML + manifest
    └── siem/       # Phase 7 — SIEM bundles
```

---

## 8. Configuration additions (planned)

Extend `configs/config.yaml.example` as phases land:

```yaml
# Phase 3+
ingestion:
  rss:
    feed_urls: []
    poll_interval_seconds: 300

# Phase 4
relevance_engine:
  min_score: 0.6
  max_batch_size: 50

# Phase 5
detection_engine:
  formats: [sigma, kql, spl]
  max_variants: 3

# Phase 6
validation_pipeline:
  strict_schema: true
  enable_hallucination_check: true

# Phase 7
feedback_loop:
  enabled: true
  max_retries: 2

# Phase 8
models:
  embeddings:
    name: bge-small
    provider: ollama
```

---

## 9. Risk register

| Risk | Mitigation |
|------|------------|
| LLM hallucinations in rules | Phase 6 judge + ATT&CK validator; feedback loop |
| RSS feed instability | Retries, timeouts, per-feed error isolation |
| Model API changes | Abstract `BaseLLMClient`; config-only model names |
| Cost / latency at scale | Batch caps, relevance gate before Phi-4, caching |
| Prompt drift | Versioned prompts; log prompt version per artifact |

---

## 10. Definition of done (full pipeline)

The platform is **production-ready** when:

1. RSS feeds ingest automatically on a schedule.
2. Irrelevant threats are filtered before expensive Phi-4 calls.
3. Detection rules are generated in at least Sigma format with ATT&CK mapping.
4. Validation produces a clear pass/fail with actionable issues.
5. Valid rules export to `outputs/exports/` for SOC/SIEM.
6. Invalid rules enter feedback and retry with bounded attempts.
7. Models are swappable via `configs/config.yaml` without code changes.
8. Pipeline runs are logged, traceable, and container-deployable.

---

## 11. Next action

**Start Phase 2** when approved:

1. Implement `OllamaClient` and `VLLMClient` `generate()` methods.
2. Add `utils/prompt_loader.py`.
3. Wire `ThreatPipeline.run()` across all stages.
4. Add mock LLM tests.

---

*Last updated: Phase 1 complete — foundation only; pipeline logic pending.*
