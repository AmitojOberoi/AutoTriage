
from abc import ABC, abstractmethod
from pathlib import Path

from core.finding import Finding


class ScannerAdapter(ABC):
    """Base interface for scanner result adapters."""

    @abstractmethod
    def parse(self, result_path: Path) -> list[Finding]:
        """Parse scanner output into unified findings."""
        raise NotImplementedError
