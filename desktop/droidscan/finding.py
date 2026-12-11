from dataclasses import dataclass, asdict, field

SEVERITIES = ["info", "low", "medium", "high"]


def sev_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


@dataclass
class Finding:
    severity: str      # info | low | medium | high
    check: str         # e.g. "firmware.patch_level"
    title: str         # short human summary
    detail: str = ""   # evidence and what to do about it
    subject: str = ""  # package name, property, file...

    def to_dict(self):
        return asdict(self)
