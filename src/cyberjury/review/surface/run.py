"""The resolve, probe, detect, and result stages of one surface review."""

from __future__ import annotations

from cyberjury.review.recorder import Recorder
from cyberjury.review.session import TargetDocument
from cyberjury.review.surface.detect import detect_exposures, exposures_document, severity_summary
from cyberjury.review.surface.dns import resolver_lookup
from cyberjury.review.surface.probe import Fetch, http_fetch, observations_document, probe_assets
from cyberjury.review.surface.resolve import Lookup, assets_document, resolve_assets, system_lookup
from cyberjury.review.surface.target import SurfaceTarget


def run_surface_review(
    target: SurfaceTarget,
    *,
    recorder: Recorder,
    lookup: Lookup | None = None,
    fetch: Fetch | None = None,
) -> None:
    """Decide each asset's scope, probe the in-scope ones when the scope allows it, and record their exposures."""
    resolvers = target.scope.resolvers
    lookup = lookup or (resolver_lookup(resolvers) if resolvers else system_lookup)
    with recorder.stage("resolve") as measure:
        assets = resolve_assets(target.assets, target.scope, lookup=lookup)
        measure.metrics.update(assets=len(assets), in_scope=sum(item.status == "in_scope" for item in assets))
        measure.bind(TargetDocument(name="assets.json", value=assets_document(assets), per_attempt=True))
    with recorder.stage("probe") as measure:
        policy = target.scope.probe
        responses = (
            probe_assets(assets, policy, fetch=fetch or http_fetch, progress=measure.progress) if policy.enabled else []
        )
        measure.metrics.update(requests=len(responses))
        measure.attributes.update(enabled=policy.enabled)
        measure.bind(TargetDocument(name="observations.json", value=observations_document(responses), per_attempt=True))
    with recorder.stage("detect") as measure:
        exposures = detect_exposures(assets, responses, target.scope)
        measure.metrics.update(exposures=len(exposures))
    with recorder.stage("result") as measure:
        measure.metrics.update(exposures=len(exposures), **severity_summary(exposures))
        measure.bind(TargetDocument(name="exposures.json", value=exposures_document(exposures), per_attempt=True))
