"""Replay offline XML telemetry for reproducible experiments."""

from pathlib import Path

from wetd.collector import CollectionResult, ingest_xml
from wetd.exceptions import CollectionError
from wetd.parser import MAX_XML_LENGTH


def replay_directory(
    directory: Path,
) -> CollectionResult:
    """Replay XML event files from a local directory."""
    directory = Path(directory)

    if not directory.is_dir():
        raise CollectionError("Replay directory does not exist")

    result = CollectionResult()

    for path in sorted(directory.glob("*.xml")):
        try:
            with path.open(encoding="utf-8-sig") as file:
                xml_text = file.read(MAX_XML_LENGTH + 1)

        except (OSError, UnicodeError):
            result.rejected += 1
            continue

        ingest_xml(xml_text, result)

    result.events.sort(
        key=lambda event: (
            event.timestamp,
            event.computer,
            event.record_id,
        )
    )

    return result