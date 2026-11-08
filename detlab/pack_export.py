"""Publish immutable child generations before the protected overview pair."""
import uuid
from pathlib import Path

from detlab.pack_rendering import render_pack_html
from detlab.report import report_targets, write_reports


def write_pack_reports(report: dict, directory: Path, overwrite: bool = False) -> dict[str, Path]:
    directory = directory.resolve()
    report_targets(report, directory, overwrite)
    generations = directory / "reports"
    if generations.is_symlink() or (generations.exists() and not generations.is_dir()):
        raise ValueError("Pack report generations must be a regular directory, not a symlink")
    generation = generations / uuid.uuid4().hex
    # The random child path is created exclusively, never an overwrite destination.
    generation.mkdir(parents=True, exist_ok=False)
    entries = []
    for index, entry in enumerate(report["rules"]):
        child_dir = generation / f"rule-{index:02d}"
        write_reports(entry["report"], child_dir, overwrite=True)
        entries.append({**entry, "report_href": (child_dir / "report.html").relative_to(directory).as_posix()})
    published = {**report, "rules": entries}
    return write_reports(published, directory, overwrite, html_renderer=render_pack_html)
