# BSCA graph architecture

The graph is a controlled workflow. Python performs deterministic extraction, fingerprint matching, and NVD retrieval. GhidraMCP supplies program facts and decompilation. The local model interprets only the selected evidence.

```mermaid
flowchart TD
    A([START]) --> B[extract]
    B --> C[identify components and versions]
    C --> D[lookup CVE records]
    D --> E[collect Ghidra evidence]
    E --> F[LLM assessment]
    F --> G{unknown and more functions and budget left?}
    G -- yes --> H[refine Ghidra context]
    H --> F
    G -- no --> I[write JSON report]
    I --> J([END])
```

## State

The LangGraph `BSCAState` is a TypedDict shared between nodes:

| Field | Purpose |
|---|---|
| `binary_path` | Input PE/ELF file path |
| `config` | Application/CVE hints, Ghidra batch size and iteration limit |
| `fingerprint_config` | Reusable OSS matching rules |
| `binary_info` | SHA-256, file format, architecture, strings, imports and static metadata |
| `component_candidates` | Component candidates, matching artifacts and version candidates |
| `cve_lookup` | CVE records returned by NVD, query metadata and errors |
| `ghidra_evidence` | Program info, import/string/function pages, Xrefs, decompilations and tool-call log |
| `ghidra_offset` | Offset of the next function-list page |
| `refinement_iteration` | Number of LLM assessments performed |
| `assessment` | Structured vulnerability assessment |
| `report` | Final structured result |
| `errors` | Non-fatal extraction/integration errors |

## Nodes and edges

1. **extract** computes the file hash and extracts PE/ELF metadata, imports and printable strings. It does not use the LLM.
2. **identify** applies the configured component fingerprints. A component candidate is emitted only when at least one configured marker matches. Version candidates require a matching version signature; the pipeline never guesses a version from a broad affected range.
3. **cve_lookup** queries the NVD API by the configured CVE ID, or by component keyword when no CVE ID is set.
4. **ghidra** connects to GhidraMCP through LangChain MCP Adapters. It retrieves program information, function/import/string pages, finds Xrefs for configured markers, decompiles bounded function candidates and collects caller lists for reachability context. Only read-only Ghidra tools are called.
5. **assess** sends selected observations to the LM Studio model using LangChain. The model returns a Pydantic-validated assessment. Addresses are then checked against the actual Ghidra observations.
6. **refine** retrieves the next function page only when the assessment is unknown, more functions are available and the iteration budget has not been exhausted.
7. **report** writes the complete JSON result to a SHA-256-named report file.

The normal edges are `START → extract → identify → cve_lookup → ghidra → assess`. The conditional edge from `assess` selects `refine` or `report`. The edge `refine → assess` is bounded by `max_refinement_iterations`; the graph also uses a LangGraph recursion limit.

## Verdict policy

- `vulnerable` requires a decompiled function entry address, an excerpt that exactly matches the observed pseudocode (whitespace-normalized), and `vulnerable_code_present=true`.
- `not_vulnerable` requires the same evidence validation and `fixed_code_present=true`.
- Otherwise the result is `unknown`.

The caller query exposed by GhidraMCP is one level deep. The current workflow therefore does not claim full reachability from a program entry point; `reachable` remains unknown unless an explicit entry-point path is available in the evidence. This guard prevents a missing function, a tool failure, or a malformed model response from being interpreted as a negative vulnerability finding. It does not prove that the model's interpretation of valid code is correct. Independent review of the disassembly/Xrefs and, where possible, source diff or testing remains necessary.
