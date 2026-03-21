"""Run reproducible Tiny8 fuzzing benchmarks from predefined configurations."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "tiny8"
DEFAULT_REPORT_DIR = REPO_ROOT / "benchmarks" / "reports"


def _load_module(module_name: str, path: Path):
    """Load a Python module directly from a file path.

    Args:
        module_name: Name to register in ``sys.modules``.
        path: Source file path for the module.

    Returns:
        Loaded module object.

    Raises:
        RuntimeError: If the module cannot be loaded from ``path``.
    """
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {module_name} from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def load_tiny8_modules():
    """Load only the assembler and CPU modules without importing the package root."""
    if "tiny8.assembler" in sys.modules and "tiny8.cpu" in sys.modules:
        return sys.modules["tiny8.assembler"], sys.modules["tiny8.cpu"]

    import types

    pkg = types.ModuleType("tiny8")
    pkg.__path__ = [str(SRC_ROOT)]
    sys.modules["tiny8"] = pkg

    _load_module("tiny8.memory", SRC_ROOT / "memory.py")
    _load_module("tiny8.utils", SRC_ROOT / "utils.py")
    assembler_mod = _load_module("tiny8.assembler", SRC_ROOT / "assembler.py")
    cpu_mod = _load_module("tiny8.cpu", SRC_ROOT / "cpu.py")
    return assembler_mod, cpu_mod


def load_json(path: Path) -> dict:
    """Read and parse a JSON file.

    Args:
        path: Path to the JSON file.

    Returns:
        Parsed JSON object.
    """
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def resolve_asm_path(raw_path: str) -> Path:
    """Resolve a benchmark ASM path relative to the repository root.

    Args:
        raw_path: Absolute or repo-relative assembly file path.

    Returns:
        Absolute resolved path to the assembly file.
    """
    path = Path(raw_path)
    if not path.is_absolute():
        path = REPO_ROOT / raw_path
    return path.resolve()


def unique_violation_key(violation: dict) -> tuple:
    """Return the deduplication key for a math violation record.

    Args:
        violation: Violation dictionary produced by the CPU.

    Returns:
        Tuple that identifies a unique violation site and category.
    """
    return (
        violation.get("pc"),
        violation.get("op"),
        violation.get("kind"),
        violation.get("instr"),
    )


def sample_fuzz_value(violations: list[dict], key: tuple) -> dict | None:
    """Return one example fuzz input for a unique violation key.

    Args:
        violations: Full list of recorded violations.
        key: Unique violation key returned by :func:`unique_violation_key`.

    Returns:
        Sample fuzz-value dictionary for the matching violation, if any.
    """
    for violation in violations:
        if unique_violation_key(violation) == key:
            return violation.get("fuzz_value")
    return None


def git_commit_hash(repo_root: Path) -> str | None:
    """Return the current git commit hash for the repository, if available.

    Args:
        repo_root: Repository root to run ``git`` within.

    Returns:
        Commit hash string, or ``None`` if it cannot be determined.
    """
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo_root,
            check=True,
            capture_output=True,
            text=True,
        )
        return result.stdout.strip()
    except Exception:
        return None


def tiny8_version() -> str | None:
    """Extract the package version string from ``tiny8.__init__``.

    Returns:
        Tiny8 version string, or ``None`` if it cannot be determined.
    """
    try:
        text = (REPO_ROOT / "src" / "tiny8" / "__init__.py").read_text(encoding="utf-8")
    except OSError:
        return None
    marker = '__version__ = "'
    start = text.find(marker)
    if start == -1:
        return None
    start += len(marker)
    end = text.find('"', start)
    if end == -1:
        return None
    return text[start:end]


def benchmark_run(
    assembler_mod,
    cpu_mod,
    run_cfg: dict,
    default_seed: int | None,
    default_debug_mode: bool,
) -> dict:
    """Execute one benchmark run and summarize the results.

    Args:
        assembler_mod: Loaded Tiny8 assembler module.
        cpu_mod: Loaded Tiny8 CPU module.
        run_cfg: One run entry from the benchmark config.
        default_seed: Default fuzz seed from the top-level config.
        default_debug_mode: Default debug-mode flag from the top-level config.

    Returns:
        Dictionary containing run configuration, timing, and violation summary.
    """
    asm_path = resolve_asm_path(run_cfg["asm_path"])
    fuzz_mode = run_cfg["fuzz_mode"]
    fuzz_max_passes = run_cfg["fuzz_max_passes"]
    max_steps = run_cfg["max_steps"]
    fuzz_seed = run_cfg.get("fuzz_seed", default_seed)
    debug_mode = run_cfg.get("debug_mode", default_debug_mode)

    start = time.perf_counter()
    asm = assembler_mod.assemble_file(str(asm_path))
    cpu = cpu_mod.CPU(
        debug_mode=debug_mode,
        fuzz_mode=fuzz_mode,
        fuzz_max_passes=fuzz_max_passes,
        fuzz_seed=fuzz_seed,
    )
    cpu.load_program(asm)
    cpu.run(max_steps=max_steps, show_progress=False)
    elapsed = time.perf_counter() - start

    signatures = sorted({unique_violation_key(v) for v in cpu.math_violations})
    unique_violations = [
        {
            "pc": sig[0],
            "op": sig[1],
            "kind": sig[2],
            "instr": sig[3],
            "sample_fuzz_value": sample_fuzz_value(cpu.math_violations, sig),
        }
        for sig in signatures
    ]

    return {
        "asm_path": str(asm_path.relative_to(REPO_ROOT)),
        "fuzz_mode": fuzz_mode,
        "fuzz_max_passes": fuzz_max_passes,
        "max_steps": max_steps,
        "debug_mode": debug_mode,
        "fuzz_seed": fuzz_seed,
        "elapsed_seconds": round(elapsed, 6),
        "total_violations": len(cpu.math_violations),
        "unique_violation_count": len(unique_violations),
        "fuzz_passes_executed": cpu.fuzz_passes_executed,
        "unique_violations": unique_violations,
    }


def render_markdown(report: dict) -> str:
    """Render a benchmark report as a Markdown summary table.

    Args:
        report: Report dictionary returned by :func:`build_report`.

    Returns:
        Markdown text for the report.
    """
    lines = [
        f"# Tiny8 Benchmark Report: {report['benchmark_name']}",
        "",
        f"- Generated: {report['generated_at_utc']}",
        f"- Config: `{report['config_path']}`",
        f"- Tiny8 version: `{report.get('tiny8_version') or 'unknown'}`",
        f"- Git commit: `{report.get('git_commit') or 'unknown'}`",
        f"- Python: `{report['python_version']}`",
        f"- Platform: `{report['platform']}`",
        "",
        "| ASM | Mode | Passes | Max Steps | Seed | Unique Violations | Total Violations | Executed Passes | Time (s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    for run in report["runs"]:
        lines.append(
            "| `{asm}` | `{mode}` | {passes} | {steps} | {seed} | {unique_count} | {total_count} | {executed} | {elapsed:.6f} |".format(
                asm=run["asm_path"],
                mode=run["fuzz_mode"],
                passes=run["fuzz_max_passes"],
                steps=run["max_steps"],
                seed=run["fuzz_seed"],
                unique_count=run["unique_violation_count"],
                total_count=run["total_violations"],
                executed=run["fuzz_passes_executed"],
                elapsed=run["elapsed_seconds"],
            )
        )

    return "\n".join(lines) + "\n"


def build_report(config_path: Path, config: dict, runs: list[dict]) -> dict:
    """Assemble top-level report metadata and run results.

    Args:
        config_path: Path to the benchmark configuration file.
        config: Parsed configuration object.
        runs: List of individual run summaries.

    Returns:
        Full report dictionary ready for serialization.
    """
    return {
        "benchmark_name": config["name"],
        "config_path": str(config_path.relative_to(REPO_ROOT)),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tiny8_version": tiny8_version(),
        "git_commit": git_commit_hash(REPO_ROOT),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "runs": runs,
    }


def write_report_files(report: dict, output_dir: Path) -> tuple[Path, Path]:
    """Write JSON and Markdown report files to disk.

    Args:
        report: Report dictionary to serialize.
        output_dir: Directory where report files should be written.

    Returns:
        Tuple ``(json_path, markdown_path)`` for the generated files.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_name = report["benchmark_name"].replace(" ", "_")
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = output_dir / f"{safe_name}_{timestamp}"

    json_path = base.with_suffix(".json")
    md_path = base.with_suffix(".md")

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return json_path, md_path


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments for the benchmark runner.

    Returns:
        Parsed namespace containing config and output paths.
    """
    parser = argparse.ArgumentParser(
        description="Run reproducible Tiny8 fuzzing benchmarks from a JSON config file."
    )
    parser.add_argument(
        "--config",
        required=True,
        help="path to benchmark configuration JSON",
    )
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_REPORT_DIR),
        help="directory for generated reports",
    )
    return parser.parse_args()


def main() -> int:
    """Run the benchmark script entry point.

    Returns:
        Exit status code.
    """
    args = parse_args()
    config_path = Path(args.config).resolve()
    output_dir = Path(args.output_dir).resolve()
    config = load_json(config_path)
    assembler_mod, cpu_mod = load_tiny8_modules()

    default_seed = config.get("fuzz_seed")
    default_debug_mode = bool(config.get("debug_mode", True))

    runs = [
        benchmark_run(assembler_mod, cpu_mod, run_cfg, default_seed, default_debug_mode)
        for run_cfg in config["runs"]
    ]
    report = build_report(config_path, config, runs)
    json_path, md_path = write_report_files(report, output_dir)

    print(f"JSON report: {json_path}")
    print(f"Markdown report: {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
