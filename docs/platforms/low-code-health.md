# Low-code platform health score

SecGuard exposes health.low_code separately from the generic application risk score. The fields describe model-specific evidence, not a replacement for security findings or an overall platform-health SLA.

## Dimensions and version

The score version is low-code-health/1. Its dimensions are:

| Dimension | Weight | Evidence |
| --- | ---: | --- |
| Model security | 50% | Findings emitted by the Mendix or OutSystems model rule catalogue, with platform rule IDs, severities and locations |
| Model coverage | 30% | Mendix model-area coverage or OutSystems export diagnostics and recognized module inventory |
| Platform compatibility | 20% | Mendix Studio Pro/MxBuild version and build status, or the OutSystems export contract version and completeness |

Security starts at 100 and applies cumulative finding penalties: critical 40, high 20, medium 8 and low 3. The score is clamped to 0–100. Coverage uses the analyser's declared area states: analysed = 1.0, partial = 0.5, inventory-only = 0.25; not-present areas are excluded. OutSystems complete recognized exports score 100; partial exports with analyzable modules score 60; exports without modules are unavailable. Compatibility requires a recorded supported version/format and successful/complete evidence.

The aggregate uses the weighted mean of measurable dimensions and renormalizes weights only when a dimension is unavailable. However, any unavailable/partial dimension makes the aggregate status partial; an aggregate is measured only when all three dimensions are measured. A partial result is never presented as a fully comparable score. If no dimension is measurable, the score is null and status is unavailable.

## Comparability

Scores can only be compared when status is measured, platform names match and the comparison_group matches. Mendix and OutSystems scores are never mixed. Version-unverified exports have a version-unverified group and are not marked comparable. Coverage differences must be reviewed even within a same-version group; SecGuard exposes assessed areas, dimensions and limitations so a consumer can reject non-equivalent scans.

## Finding remediation and verification

Platform findings carry action text, evidence and model-element locations from the rule catalogue. The recommended remediation must be applied in the owning model (Studio Pro/Service Studio), not by changing a derived JSON export. Re-export and rescan after the change; a finding is resolved only when the corresponding platform rule no longer reports it. For Java actions, custom code, runtime policy and model areas outside the export contract, SecGuard must request a manual review rather than claim verification.

## Calibration and limitations

These weights and penalties are an initial transparent policy, not empirically calibrated probabilities of compromise or maintainability. They are deliberately versioned for future calibration. They do not encode runtime exposure, usage, compensating controls, dependency vulnerabilities or service availability. Those concerns remain in their own scan dimensions. A scan with no findings does not imply a safe model if the export is partial or empty.
