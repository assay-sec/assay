"""live-logs fix pass, review P10: the captures of the browser pass that C59 lists exist."""

from __future__ import annotations

from pathlib import Path

CAPTURES = Path(__file__).parent.parent / ".specs" / "features" / "live-logs" / "captures"

WANTED = {
    "logs-search-100k-1440.png",  # Logs, 100 000 lines, search marks
    "logs-json-390-light.png",  # Logs, indented JSON, phone width, light theme
    "live-external-scan-1440-dark.png",  # Live following a scan started in another process
    "live-session-expired-1440-dark.png",  # the connection lost for good: expired session
    "live-hunter-1440.png",  # the hunter lane before the readability fix
    "live-hunter-fixed-1440-dark.png",  # the lane with the real hunt data, assistant open
    "live-hunter-fixed-390-light.png",
    "live-hunter-light-900.png",
    "live-hunter-390.png",
}


def test_browser_pass_captures_cover_what_c59_lists() -> None:
    if not CAPTURES.is_dir():
        return  # the planning record is not part of this checkout
    names = {p.name for p in CAPTURES.glob("*.png")}
    assert names >= WANTED, sorted(WANTED - names)
    assert all((CAPTURES / n).stat().st_size > 10_000 for n in WANTED)
