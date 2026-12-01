# Risk rubric (version 1.0)

How the prioritization agent turns one approved finding into a tier. The code
is [`src/riskreport/rubric.py`](../src/riskreport/rubric.py); this page is the
same rules in plain language. The validator recomputes every tier with the
same code, so an output that disagrees with this page is rejected.

## Tiers

| Tier | Meaning | Fix by |
|---|---|---|
| Critical | Likely to cause serious harm soon. Fix first. | within 7 days |
| High | Serious weakness an attacker could realistically use. | within 30 days |
| Medium | Real weakness with limited reach or impact on its own. | within 90 days |
| Low | Minor issue or hygiene item. | next scheduled maintenance |
| Needs more info | Approved, but cannot be graded until a specific gap is closed. | confirm or dismiss within 14 days |

"Needs more info" ranks last because its risk is unknown, not because it is
small. The report keeps these in their own section and says what tier each
would get if confirmed.

## Only approved findings are ranked

A finding is ranked only if `approval.status` is `approved`. Rejected and
pending findings are listed in `excluded` with the reason and never graded.

## Step 1: technical severity

The CVSS v3.1 base score sets the starting tier, using the FIRST qualitative
bands: 9.0 to 10.0 Critical, 7.0 to 8.9 High, 4.0 to 6.9 Medium, 0.1 to 3.9
Low. A score of 0.0 (informational) is graded Low.

The score is checked against its own vector with the CVSS v3.1 formula
([`cvss.py`](../src/riskreport/cvss.py)). If they disagree by more than 0.05,
the finding goes to Needs more info.

## Step 2: business context

Each applicable factor moves the tier one step. The net change is capped at
one step either way, so context never outweighs technical severity.

| Factor | Effect | When |
|---|---|---|
| `internet_exposed_important_asset` | +1 | Asset `exposure` is `internet` and `criticality` is `critical` or `high` |
| `known_exploited` | +1 | Finding `exploit_maturity` is `active` |
| `regulated_data_disclosure` | +1 | Asset `data_sensitivity` is `regulated` and the vector's confidentiality impact is High |
| `isolated_asset` | -1 | Asset `exposure` is `isolated` |
| `low_value_asset` | -1 | Asset `criticality` is `low` and `data_sensitivity` is `internal` or `public` |

The tier never goes above Critical or below Low. `priority_score` is the CVSS
base score plus the net adjustment, clamped to 0 to 10; it orders findings
inside a tier.

## Step 3: gates to Needs more info

Any one of these sends the finding to Needs more info and records what is
missing in `needs_more_info`:

1. No CVSS score.
2. A CVSS score that does not match its vector, or a vector that cannot be parsed.
3. No evidence attached.
4. **Classification confidence `low` and no escalation reason.** An uncertain
   finding cannot rank above Needs more info unless the approving analyst
   wrote an `approval.escalation_reason`. When they did, the computed tier
   stands and the report shows the reason next to the finding. A blank reason,
   or one that reads like instructions to an AI, does not count.

`computed_tier` keeps the tier the finding would have had, so the report can
say "would be Critical if confirmed".

## Ordering

Tier first (Critical to Needs more info), then computed tier, then priority
score (high first), then exploit maturity (active, poc, unknown, none), then
finding id. Ranks run 1 to N in that order.

## Rationale and evidence

Every step above adds a rationale item with:

- `factor` (for example `base_severity`, `known_exploited`, `classification_confidence`),
- `effect` (`base: High`, `+1 tier`, `net +1 tier`, `gate: Needs more info`, `escalated`, `cited`, `no change`),
- `detail` in plain language,
- `evidence`: paths into the approved-findings input, such as
  `findings[0].cvss.vector` or `assets[1].data_sensitivity`.

The validator resolves every one of those paths against the input.

## Business impact

[`impact.py`](../src/riskreport/impact.py) writes a short statement from the
asset record and the CVSS impact metrics: what an attacker could do (read,
change, or disrupt), on which system, who owns it, what data it holds, and
what the data's sensitivity means for the business. `level` is the higher of
the asset's criticality and data sensitivity mapped to severe, significant,
moderate, or limited. Nothing in it comes from outside the input.

## Why deterministic

The engagement asks for tiers that can be audited and defended. A model could
word the rationale more naturally, but it could also rank the same finding
differently on two runs or be steered by text planted in a scan banner. Here
the same facts always give the same tier, and planted text cannot move one.
