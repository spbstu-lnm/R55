from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from .pipeline import build_pipeline


def _arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="bsca",
        description="Run the LangGraph BSCA pipeline against one executable file.",
    )
    parser.add_argument("binary", help="Path to PE or ELF binary")
    parser.add_argument("--config", default="config/analysis.json")
    parser.add_argument("--fingerprints", default="config/components.json")
    parser.add_argument("--output", default="reports")
    return parser.parse_args()


async def _run(args: argparse.Namespace) -> dict:
    graph, _client = await build_pipeline(args.config, args.fingerprints)
    result = await graph.ainvoke(
        {
            "binary_path": str(Path(args.binary).resolve()),
            "config": json.loads(Path(args.config).read_text(encoding="utf-8")),
            "fingerprint_config": json.loads(
                Path(args.fingerprints).read_text(encoding="utf-8")
            ),
            "output_path": args.output,
            "ghidra_offset": 0,
            "refinement_iteration": 0,
            "errors": [],
        },
        config={"recursion_limit": 30},
    )
    return {
        "report_path": result.get("output_path"),
        "assessment": result.get("assessment"),
        "component_candidates": result.get("component_candidates", []),
    }


def main() -> None:
    args = _arguments()
    try:
        result = asyncio.run(_run(args))
    except KeyboardInterrupt:
        raise
    except Exception as exc:
        print(f"BSCA failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
