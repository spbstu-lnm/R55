# R55

Reverse engineering laboratory work 5: automated binary software composition analysis (BSCA).

## Pipeline

The implementation is a controlled LangGraph workflow. Static extraction and candidate filtering are deterministic; the local LLM is used for semantic interpretation of selected Ghidra evidence.

1. Extract binary metadata, hashes, strings, imports, and format information.
2. Identify OSS component candidates and version candidates from configurable fingerprints.
3. Retrieve CVE records for identified components.
4. Query Ghidra through GhidraMCP and ask the LLM to assess selected code evidence.
5. Validate evidence references and emit a structured JSON report.

Insufficient evidence must result in `unknown`, not a guessed component version or vulnerability verdict.

Only reusable component fingerprints, application metadata, and the selected CVE identifier are configured before a run. File-specific pseudocode, target-function addresses, expected versions, and expected vulnerability verdicts are not seeded into the pipeline. NVD and Ghidra observations are fetched during execution, and the Ghidra program hash must match the input file hash.

## Layout

- `src/bsca/`: pipeline implementation.
- `config/`: component fingerprints and CVE analysis inputs.
- `reports/`: generated JSON reports; binary files and generated results are not committed by default.

## Environment

The intended local model provider is LM Studio's OpenAI-compatible API. GhidraMCP is connected through LangChain MCP Adapters. See [docs/SETUP.md](docs/SETUP.md) for setup and run instructions.
