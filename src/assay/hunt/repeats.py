"""hunt-context S1 (AD-434): the repeated-action detector. A small model loops on the same command
with the same answer until its slice ends; this tells it once, refuses it after, and stops the task
after a few refusals. Pure: no clock, no I/O. The levels are constants of code, never config (the
AD-398 style).

Levels per task: the 2nd identical command runs and carries a notice when its output is also the
same; the 3rd and later is refused without running; the 5th refusal sets `stopped`.
`target_restart` forgets the commands (a retry after a restart is not a repeat)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

REFUSE_FROM = 3  # the run number of the same command that is refused
STOP_AFTER = 5  # refusals in one task that end it
CHAIN = 3  # different commands in a row with the same exit code and output
ALLOWED = (
    "run a different command, use target_restart if the target's state changed, or report what "
    "you have with report_finding"
)
REFUSAL = f"repeated: this exact command already ran twice in this task; {ALLOWED}"
STOPPED = (
    f"repeated: too many repeated commands, the task is over; report what you have ({ALLOWED})"
)
SAME = "same command and same output as step {step}; change the approach or report"
CHAINED = "same exit code and output as steps {steps} (different commands); change the approach"


def normalise(command: str) -> str:
    """Whitespace runs collapse to one space, the ends are trimmed and a trailing `# comment`
    outside quotes is dropped (criterion 1)."""
    quote = ""
    cut = len(command)
    for i, ch in enumerate(command):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or command[i - 1].isspace()):
            rest = command[i:]
            if "\n" not in rest:
                cut = i
            break
    return " ".join(command[:cut].split())


def signature(code: int, out: str, err: str) -> str:
    return hashlib.sha256(f"{code}\0{out}\0{err}".encode(errors="replace")).hexdigest()[:16]


@dataclass
class Repeats:
    seen: dict[str, list[tuple[int, str]]] = field(default_factory=dict)  # command -> (step, sig)
    recent: list[tuple[str, str, int]] = field(default_factory=list)  # (command, sig, step)
    refusals: int = 0
    notices: int = 0

    @property
    def stopped(self) -> bool:
        return self.refusals >= STOP_AFTER

    def check(self, command: str) -> str | None:
        """The refusal text when this command may not run, else None."""
        if len(self.seen.get(normalise(command), [])) >= REFUSE_FROM - 1:
            self.refusals += 1
            return STOPPED if self.stopped else REFUSAL
        return None

    def record(self, command: str, step: int, code: int, out: str, err: str) -> str | None:
        """Note a command that ran; the notice to add to its result, or None."""
        norm, sig = normalise(command), signature(code, out, err)
        notice = None
        earlier = [s for s, h in self.seen.get(norm, []) if h == sig]
        if earlier:
            notice = SAME.format(step=earlier[-1])
        self.seen.setdefault(norm, []).append((step, sig))
        self.recent = [*self.recent, (norm, sig, step)][-CHAIN:]
        last = self.recent
        if (
            notice is None
            and len(last) == CHAIN
            and len({h for _, h, _ in last}) == 1
            and len({n for n, _, _ in last}) == CHAIN
        ):
            notice = CHAINED.format(steps=", ".join(str(s) for _, _, s in last))
        if notice:
            self.notices += 1
        return notice

    def reset(self) -> None:
        self.seen.clear()
        self.recent.clear()
