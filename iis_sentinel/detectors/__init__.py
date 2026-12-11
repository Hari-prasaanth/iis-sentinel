"""Vulnerability detectors for IIS-Sentinel."""
from iis_sentinel.detectors.base import Detector, Finding
from iis_sentinel.detectors.nemesiis import NemesIISDetector
from iis_sentinel.detectors.iis2bleed import IIS2BleedDetector

# Registry keyed by the short name used on the command line.
DETECTORS = {
    "nemesiis": NemesIISDetector,
    "iis2bleed": IIS2BleedDetector,
}

__all__ = ["Detector", "Finding", "NemesIISDetector", "IIS2BleedDetector", "DETECTORS"]
