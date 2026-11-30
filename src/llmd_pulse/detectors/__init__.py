"""Detectors. Each finds candidates and investigates them through ReadOnlyTools."""

from __future__ import annotations


def default_detectors() -> list:
    from .crash import CrashDetector
    from .gpu_scheduling import GpuSchedulingDetector
    from .image_pull import ImagePullDetector
    from .readiness import ReadinessDetector
    from .routing import RoutingDetector

    return [GpuSchedulingDetector(), ImagePullDetector(), CrashDetector(), ReadinessDetector(), RoutingDetector()]
