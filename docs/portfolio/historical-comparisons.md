# Portfolio historical comparison rules

SecGuard compares each scan with the latest earlier **complete** scan for the same system. A partial scan is retained as evidence, but it never replaces that baseline.

## Finding lifecycle

Finding identity is the tuple `rule_id`, `location`, and `title`.

- **New**: present in the current scan and absent from the complete baseline.
- **Persistent (API field: `existing`)**: present in both scans without a severity increase. Severity reductions remain persistent.
- **Regressed**: present in both scans, but its normalized severity increased. The severity order is informational, low, medium, high, critical.
- **Resolved**: present in the complete baseline and absent from the current complete scan.

A severity reduction remains persistent; it is not counted as a resolution. A finding with a changed identity is treated as a new finding and the old identity as resolved only when the scan is complete.

## Partial and missing coverage

A partial scan can confirm findings it observed. It cannot prove that unobserved findings were fixed. Therefore:

- Partial scans report zero resolved findings.
- Partial scans do not create a negative severity delta that looks like improvement.
- Partial scans do not become the next complete comparison baseline.
- Portfolio trends count partial scans separately from finding lifecycle activity.
- A missing scan is not a clean scan and contributes no resolution event.

The portfolio security view shows the latest scan coverage and adds a period-level partial-scan count and caveat. Complete-scan comparisons also expose risk-score movement and repository component exposure deltas. Component counts are marked unavailable for platforms or scans that do not provide dependency inventory; unavailable is not the same as zero. Portfolio component totals include only systems with inventory, report that system count explicitly, and sum per-system package/advisory exposure so the same package in two systems remains two affected system exposures.

## Ranking and score

Systems are ordered by the current risk score, highest risk first, with the system name as a deterministic tie-breaker. The rating is a presentation conversion of the 0–100 risk score; it is not a separate risk calculation. Score deltas and component-exposure deltas are calculated only against the latest earlier complete scan. A positive risk-score delta means the numeric risk score increased; component deltas are count differences, not severity judgements.

## Retention caveat

Historical comparisons can only use scan records that remain stored. The retention policy keeps the newest scan for each system and may remove older snapshots. When older snapshots have been pruned, comparisons across the removed period cannot be reconstructed from the remaining scan data. Each system summary therefore exposes the oldest and newest retained scan timestamps and retained scan count. Reports should use those dates and avoid implying complete history beyond the retained window.
