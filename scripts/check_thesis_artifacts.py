"""Recompute the thesis tables and their derived claims without editing the checkout."""

import argparse
import difflib
from pathlib import Path
import shutil
import sys
import tempfile

#: Project root containing the versioned documents and input data.
ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))


def check_documents(root: Path, refresh: bool = False) -> None:
    """Compare every generated table, number and macro, including missing documents."""
    from scripts.generate_docs_tables import (
        generate_dht_retention_tables,
        generate_thesis_statistical_results,
        generate_threat_model_tables,
    )

    docs = root / "docs"
    with tempfile.TemporaryDirectory() as temp:
        output = Path(temp)
        for name, generator in (
            ("dht_retention_report.md", generate_dht_retention_tables),
            ("threat_model.md", generate_threat_model_tables),
        ):
            target = output / name
            shutil.copyfile(docs / name, target)
            table = generator(str(root), output_markdown_path=str(target))
            if not table or "N/A" in table or table not in target.read_text(encoding="utf-8"):
                raise ValueError(f"{name}: missing table or source measurements")
        tex = output / "thesis_statistical_results.tex"
        generate_thesis_statistical_results(str(root), str(tex))
        verify_outputs(docs, [output / "dht_retention_report.md", output / "threat_model.md", tex], refresh)


def verify_outputs(docs: Path, generated: list[Path], refresh: bool = False) -> None:
    """Show aggregate-only differences. A check must never repair its own expected output."""
    differences = []
    for path in generated:
        saved = docs / path.name
        actual = path.read_text(encoding="utf-8")
        if not actual.strip():
            raise ValueError(f"Empty generated document: {path.name}")
        previous = saved.read_text(encoding="utf-8")
        if previous != actual:
            differences.append(path.name)
            if refresh:
                saved.write_text(actual, encoding="utf-8")
            else:
                print("\n".join(difflib.unified_diff(
                    previous.splitlines(), actual.splitlines(), path.name, "regenerated", n=0, lineterm=""
                )))
    if differences and not refresh:
        raise ValueError(f"Outdated thesis results: {', '.join(differences)}. Review --refresh before committing.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--refresh", action="store_true", help="Update tracked generated tables for review")
    modes.add_argument("--bundle", type=Path, help="Build a new verified directory from GitHub Actions inputs")
    args = parser.parse_args()
    check_documents(ROOT, args.refresh)
    if args.bundle:
        from scripts.thesis_bundle import collect
        collect(ROOT, args.bundle)
