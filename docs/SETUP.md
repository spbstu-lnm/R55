# BSCA pipeline setup

## 1. Requirements

- Python 3.10 or newer.
- Ghidra with the GhidraMCP extension installed and enabled.
- LM Studio with the selected local model loaded.
- Network access to NVD for live CVE lookup (optional; unavailable lookup is recorded in the report).

The pipeline is intentionally read-only with respect to the Ghidra project. It calls program-information, listing, cross-reference, and decompilation tools only.

## 2. Start GhidraMCP

Open the target executable in Ghidra and wait for auto-analysis to finish. Enable the GhidraMCP plugin.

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

## 5. Configure fingerprints and the selected CVE

Edit `config/analysis.json`:

- `application`: application name.
- `target_cve`: the CVE ID selected in the first part of the laboratory work.
- `analyst_context`: public CVE description, affected-version range and upstream patch semantics. Treat local reverse-engineering observations as hypotheses; do not enter an expected verdict.
- `ghidra.string_hints` and `ghidra.function_name_hints`: public advisory terms and Ghidra-generated function names that can guide string/Xref/function selection. Names like `FUN_...` are search hints, not source-level identifications.
- `max_refinement_iterations`: maximum additional Ghidra batches requested when the first assessment is inconclusive.

Add reusable component fingerprints to `config/components.json`. PE file/product version resource fields (such as `FileVersion`, `ProductVersion`, `ProductName`, and `CompanyName`) are extracted when present and can be matched through `match_any_metadata` or a version signature's `metadata` array. Example schema:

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
      "version_signatures": [
        {
          "version": "1.2.3",
          "strings": ["Example Library 1.2.3"],
          "imports": [],
          "libraries": [],
          "metadata": ["ProductVersion=1.2.3"],
          "require_all": true
        }
      ]
    }
  ]
}
```

The example is illustrative, not a fingerprint for the selected binary. A component with no matching marker is not reported as identified. A component can be identified without a precise version; in that case the version candidate list stays empty.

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
- Version identification only returns versions that have distinguishing configured signatures.
- The initial Ghidra search is guided by public advisory hints and component fingerprint markers. Without useful hints, function-name heuristics can miss the target code.
- NVD availability and rate limits may affect CVE retrieval.
- The model's conclusions are hypotheses until independently validated.
