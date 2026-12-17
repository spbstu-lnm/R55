# BSCA pipeline setup

## 1. Requirements

- Python 3.10 or newer.
- Ghidra with the GhidraMCP extension installed and enabled.
- LM Studio with the selected local model loaded.
- Network access to NVD for live CVE lookup (optional; unavailable lookup is recorded in the report).

The pipeline is intentionally read-only with respect to the Ghidra project. It calls program-information, listing, cross-reference, call-graph, and decompilation tools only.

## 2. Start GhidraMCP

Open the same input executable in Ghidra, wait for auto-analysis to finish, and enable the GhidraMCP plugin. This is target setup only. Once the pipeline starts, it retrieves hashes, imports, strings, function metadata, Xrefs, and decompilations through MCP itself; no pseudocode or intermediate analysis result is copied into the LLM prompt by hand. The collector verifies that the SHA-256 reported by Ghidra matches the input file hash and stops on a mismatch.

Start the MCP bridge using Streamable HTTP. Use the command supported by the installed GhidraMCP version; for the current package this is:

```bash
uvx --from git+https://github.com/LaurieWired/GhidraMCP ghidra-mcp \
  --transport streamable-http \
  --mcp-host 127.0.0.1 --mcp-port 8081 \
  --ghidra-server http://127.0.0.1:8080/
```

The MCP URL is normally `http://127.0.0.1:8081/mcp`. Confirm the configured URL and port in your local GhidraMCP version.

## 3. Start LM Studio

Load the model in LM Studio and start the local server from the Developer tab (normally port 1234). Check the model identifier with:

```bash
curl http://127.0.0.1:1234/v1/models
```

Copy `.env.example` to `.env` and set `LMSTUDIO_MODEL` to the exact identifier returned by that endpoint. Adjust the Ghidra MCP URL if needed.

The pipeline uses the OpenAI-compatible Chat Completions interface through LangChain's `ChatOpenAI`. It does not rely on Gemma performing MCP tool calls itself: the LangGraph nodes call GhidraMCP tools through LangChain MCP Adapters, then pass bounded observations to the model for interpretation.

Run a minimal provider smoke test before a full analysis:

```bash
python - <<'PY'
import asyncio
import os
from dotenv import load_dotenv
from langchain_openai import ChatOpenAI

load_dotenv()
model = ChatOpenAI(
    model=os.getenv("LMSTUDIO_MODEL", "local-model"),
    base_url=os.getenv("LMSTUDIO_BASE_URL", "http://127.0.0.1:1234/v1"),
    api_key=os.getenv("LMSTUDIO_API_KEY", "lm-studio"),
    temperature=0,
)
print(asyncio.run(model.ainvoke("Reply with exactly: BSCA provider OK")).content)
PY
```

This checks text generation only. It does not establish that the model supports native function calling.

## 4. Install the project

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e .
cp .env.example .env
```

## 5. Configure reusable fingerprints and the selected CVE

Edit `config/analysis.json` only for run-level metadata and resource controls:

- `application`: application name (optional context).
- `target_cve`: the CVE ID selected for this laboratory run.
- `max_refinement_iterations`: maximum additional Ghidra batches requested when the first assessment is inconclusive.
- `ghidra.max_call_graph_roots`, `call_graph_max_depth`, `max_call_graph_functions`, and `max_callees_per_function`: generic resource bounds for traversing runtime-discovered function relationships.
- LLM input/output limits: resource controls only; they must not contain expected findings.

The CVE record is retrieved from NVD at runtime. Ghidra string/function search terms are derived from that response and the component fingerprints matched in the current input binary. SQL terms are matched as complete tokens, not arbitrary substrings. Function-like identifiers are extracted from the advisory; if a matching function is present in Ghidra, it is prioritized ahead of generic wrapper heuristics, added as a call-graph root, and receives a larger per-function decompilation allowance. The assessment payload can allocate more of its fixed code budget to that function, but the total context budget remains bounded. The collector deduplicates strings/functions/errors, caches Xrefs and call-graph queries across refinement rounds, and follows internal callees from the current run's matched functions and Xref sources. Traversal depth, roots, function count, and per-function callees are bounded by generic resource settings. Xref graph roots use the containing function address, not the Xref instruction address. Do not add file-specific observations, pseudocode, function addresses, expected component versions, patch-presence conclusions, or expected vulnerability verdicts to `analysis.json`.

Add reusable component reference fingerprints to `config/components.json`. These may contain general component identifiers such as strings, import names, library names, and PE version-resource keys. A component-specific `version_patterns` regular expression can extract a version only when it occurs in the component's textual context. Do not seed a version value observed in the selected binary. Example:

```json
{
  "schema_version": 1,
  "components": [
    {
      "name": "Example OSS library",
      "ecosystem": "native",
      "match_any_strings": ["example-library copyright marker"],
      "match_any_imports": ["example_init"],
      "match_any_libraries": ["libexample.so"],
      "match_any_metadata": ["ProductName=Example Library"],
      "version_patterns": [
        {
          "regex": "(?i)example library[^0-9]{0,16}(\\d+\\.\\d+\\.\\d+)",
          "group": 1
        }
      ]
    }
  ]
}
```

The example is illustrative, not a fingerprint for the selected binary. A component with no matching marker is not reported as identified. A component can be identified without a precise version; in that case the version candidate list stays empty. An isolated version-like string is not attributed to a component unless the configured component-specific pattern matches it.

## 6. Run

Make sure the executable is open in Ghidra and both local services are running:

```bash
bsca path/to/target.exe \
  --config config/analysis.json \
  --fingerprints config/components.json \
  --output reports
```

Equivalent invocation from a repository checkout after `pip install -e .`:

```bash
python -m bsca path/to/target.exe
```

The JSON report is written to `reports/<sha256>.json`. Its binary hash binds the result to the exact analyzed file.

## 7. Interpretation

Assessment statuses:

- `vulnerable`: the model found code evidence for the vulnerable implementation and the evidence addresses were present in Ghidra observations.
- `not_vulnerable`: the model found evidence for a fixed implementation; a simple absence of a vulnerable pattern is not enough.
- `unknown`: relevant code or sufficient evidence was unavailable, or the model response failed validation.

The report separates component/version candidates, NVD lookup results, raw Ghidra observations, LLM interpretation, tool errors, and iteration count. A JSON schema validates shape, not truth. Manually verify important conclusions against the disassembly, Xrefs, independent source diff, or tests.

## Limitations

- Component identification is fingerprint-based and depends on the quality and coverage of `components.json`; this is not a universal binary scanner.
- Version identification only returns versions supported by component-specific patterns or binary version metadata. Unrelated version-like strings are not attributed to a component.
- Ghidra search terms are derived from the runtime NVD record and matched component fingerprints, followed by generic function-name heuristics, Xrefs, and a bounded callee traversal. The graph is a partial view, not a complete call graph; it does not prove reachability from an entry point unless such a path is explicitly present. These heuristics can still miss target code, especially in stripped binaries.
- Xref and call-graph results are cached for one pipeline run. The configured traversal limits can leave relevant functions unexplored.
- NVD availability and rate limits may affect CVE retrieval.
- The model's conclusions are hypotheses until independently validated.
