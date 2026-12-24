# haql-qc — Production Data Quality Control for Reservoir Engineers

**Version 0.4.1 · ruleset 1.2.0 · Python 3.9+**

`haql-qc` audits daily and monthly production data before it reaches a reservoir model or a report. It runs entirely on your machine, reads the export you already have, and produces a JSON record of every finding tied back to the exact source row and the SHA-256 of the file it came from.

This document explains what the tool does, what it deliberately does not do, and how to reason about its output. It is written to be self-contained: an engineer should be able to read it and predict what the tool will say about their data.

---

## 1. The problem it solves

Production data arrives from vendors as CSV, XLSX, ZIP, JSON, DBF, or fixed-width exports. Every vendor names their columns differently, writes units into header rows, mixes cumulative totals with per-period volumes, and disagrees about reporting cadence. A single negative sign or an unnoticed duplicate shifts reserves, water-cut curves, and material balance for the rest of the field's life.

The checks are not hard. They have been done in spreadsheets for thirty years. What has not existed is a tool that does them deterministically, records why it fired, and leaves an audit trail good enough to defend in a technical review.

That is what `haql-qc` is. It is deliberately narrow: no model, no forecasting, no database, no cloud. A deterministic rules engine and a verifiable record.

---

## 2. Design commitments

These are the constraints that shaped every design decision. If one seems odd, this section is why.

**It never guesses silently.** Column roles are assigned with an explicit confidence and a stated basis. A column recognised by name and confirmed against its contents is `high`. One recognised by name only is `medium`. Anything ambiguous is left unresolved and reported rather than assumed.

**It never converts units it was not told about.** A column named `BORE_OIL_VOL` says *what* it measures, not what unit it is in. `Sm3`, `bbl`, and `m3` are different volumes. The tool requires `--declare-unit` rather than inferring. An energy token like `MMBtu` is deliberately not recognised, because there is no energy conversion here and accepting the token would advertise coverage that does not exist.

**It refuses rather than approximates.** A PDF, a legacy `.xls`, or an HTML page is refused by name with a reason. A tool that silently misreads a production export is worse than one that declines, because the misreading is invisible.

**It points at bytes, not at intermediates.** When a file is converted to canonical CSV to run the rules, the audit record still carries the *original* file's path and SHA-256. Every finding carries its `source_row` in that original file. You can always answer "which bytes produced this claim?"

**Ruleset versions move independently of tool versions.** The tool version tracks the package. The ruleset version tracks the *meaning* of findings. An audit record quotes the ruleset version, so a report stays interpretable after the code moves on. `0.4.1` and ruleset `1.2.0` is a deliberate combination: the tool gained an entire ingest layer and changed no rule's behaviour.

---

## 3. Install

```bash
pip install haql-qc
```

The audit engine is standard library only. Reading spreadsheets adds one optional dependency:

```bash
pip install "haql-qc[xlsx]"
```

**Licensing.** `haql-qc` is open source under the MIT License and includes an optional signed license-key mechanism. Verification is offline and needs no network call.

```bash
haql-qc --license-status                      # check status as JSON, exit 3 if invalid
export HAQL_LICENSE='HAQL2....'               # or write to ~/.config/haql/license.key
haql-qc --require-license -i data.csv -r audit.json
```

A license is an ed25519-signed token carrying company, tier, seats, and expiry. Any successful audit records the license block, so an auditor can tell which entitlement produced a report.

One caveat worth stating plainly: **in `0.4.1` the license gate is opt-in.** Unlicensed runs are permitted so you can evaluate the tool on your own data; `--require-license` is what turns enforcement on, and it is the recommended mode for CI and for anyone who intends to depend on this output. The exit code is `3` when enforcement is requested and no valid license is found.

---

## 4. Quick start

Point it at a file. That is usually the whole procedure:

```bash
haql-qc --ingest -i production_daily.csv \
        --declare-unit BORE_OIL_VOL=Sm3 \
        --declare-unit BORE_WAT_VOL=Sm3 \
        -r audit.json
```

```
rows=15634 wells=7 issues=80
  critical=0 high=12 medium=34 low=0 info=34
report -> audit.json
```

On a file with a well name, a date, and units you declare, you get the report. Nothing else is required.

### What `--ingest` does

Without `--ingest`, the tool expects canonical column names (`well_id`, `date`, `oil`, `water`, `gas`). That is fine for pipeline use and hostile to real exports, so `--ingest` detects the format from **content**, maps the schema, and runs the same rules.

Detection never trusts the file extension alone. A `.xlsx` that is really CSV is read as CSV. A `.txt` that is really XLSX is read as XLSX. The record says what it found, how it decided, and where it started:

```json
"source": {
  "path": "volve_daily.csv",
  "sha256": "fafbbb792d72d443c69c4071b7fbc7493ba6bf8cbcb878565a80dfdedc6101ab",
  "detected_format": "csv",
  "detection_reason": "comma-delimited text with a consistent field count",
  "member": null,
  "sheet": null,
  "header_row": 1,
  "rows_extracted": 15634,
  "truncated": false
}
```

`sha256` is the **original** file. If a ZIP was unpacked or an XLSX sheet was re-read as a table, that hash still identifies the bytes you handed over. `truncated` tells you whether ingest hit the row cap and stopped early — a truncated run is a partial result, and the record says so rather than letting you assume completeness.

---

## 5. Supported formats, and what gets refused

| Format | Handling |
|---|---|
| CSV / TSV | Delimiter sniffed; supports `,` `;` `\|` and tab |
| XLSX | Reads the best-ranked sheet; `--sheet` overrides. Needs the `xlsx` extra |
| ZIP | Picks the highest-ranked member; `--member` overrides |
| JSON / JSONL | Record arrays and line-delimited objects |
| DBF | dBase / FoxPro across the common version bytes |
| Fixed-width | Best effort, and honest about being best effort |

**Refused, by name and with a reason:**

- **PDF** — "PDF is a document, not a table. Export the data to CSV or XLSX first."
- **Legacy `.xls`** — "The modern format is a different file format, not a renamed one."
- **HTML** — "If this came from a web table, use the site's CSV export rather than scraping."

Simulation outputs (Eclipse `.UNSMRY` / `.SMSPEC` / `.EGRID`, PETREL, tNavigator, PFLOTRAN HDF5, PRODML, ROFF) are also refused. Those formats carry grid and block structure that a CSV conversion would destroy, so reading them requires a separate structure-preserving path. The tool will not pretend otherwise.

---

## 6. How schema mapping decides

The mapper scores every column as a candidate for each role: `well`, `date`, `oil`, `water`, `gas`, `injection`, `uptime`, `year`, `month`. Each assignment carries three things: a confidence, a **basis** explaining the reasoning, and the alternatives that lost.

From a real Norwegian Continental Shelf export:

```json
"date": {
  "role": "date",
  "column": "DATEPRD",
  "confidence": "high",
  "basis": "exact match to known date name 'dateprd'; confirmed against column contents",
  "verified": false
},
"oil": {
  "role": "oil",
  "column": "BORE_OIL_VOL",
  "confidence": "medium",
  "basis": "column name names the fluid; readings move in both directions and no rate marker is present, so this reads as a volume over the reporting period rather than a per-day rate",
  "verified": false
}
```

Read the difference between those two. `DATEPRD` is unambiguous. `BORE_OIL_VOL` is *medium* — and the reason is subtle and worth understanding: a bare fluid name with no rate marker suggests a period volume, not a daily rate, which matters because dividing by reporting days before comparing is the difference between catching a real defect and manufacturing a false one.

A third field carries the argument that killed a bug. Produced water carries its losing candidate:

```json
"water": {
  "role": "water",
  "column": "BORE_WAT_VOL",
  "confidence": "medium",
  "verified": false,
  "alternatives": ["BORE_WI_VOL"]
}
```

`BORE_WI_VOL` exists in the same file and is water *injection*. It lost. That single `alternatives` entry is what tells a reviewer the mapper saw the ambiguity and made a decision, rather than missing the column.

**Cadence is inferred, and says so.** Every mapping carries it:

```json
"cadence": {
  "granularity": "daily",
  "confidence": "medium",
  "basis": "successive dates are one day apart"
}
```

Medium confidence on cadence is honest: it is inferred from the data you gave it, and a file with missing periods would look coarser than the truth. `needs_confirmation` lists the roles the mapper would like a human to confirm; `unresolved` lists the ones it refused to guess at all.

**Injection is named by its own token, never by the fluid name.** Volve writes `BORE_WAT_VOL` for produced water and `BORE_WI_VOL` for water injection. A mapper that treated `wat` as an injection marker would relabel every produced-water reading as injected and downgrade four genuine negative-volume defects to medium. That regression is documented in the code because it is the kind of mistake that looks like a rule change rather than a mapping bug.

**Inspect before you trust.** `--explain` prints the inferred mapping as JSON without running rules:

```bash
haql-qc --ingest --explain -i production_daily.csv
```

Override anything it got wrong:

```bash
haql-qc --ingest -i data.csv --well-column WELLNAME --date-column PROD_DATE
```

---

## 7. Units: the part people get wrong

Declare them. The tool will not infer them.

```bash
--declare-unit BORE_OIL_VOL=Sm3
```

Oil and water convert to `bbl` via API MPMS 14.3.2 stock tank. Gas conversion from `Sm3` or `m3` is **geometric** — volume to volume, with **no** pressure or temperature assumption. Standard conditions for gas depend on the reporting jurisdiction and vendor, and the tool does not guess them.

If you need gas in MCF with confidence, your file must state its conditions. Until then, gas figures should be read as reported.

---

## 8. The ruleset (11 rules, `1.2.0`)

| Rule | Severity | Fires when |
|---|---|---|
| `QC001_MISSING_WELL` | critical | Row has no well identifier |
| `QC002_MISSING_DATE` | critical | Row has no parseable date |
| `QC003_UNPARSEABLE_NUMBER` | high | Numeric column holds a non-numeric value |
| `QC004_DUPLICATE_WELL_DATE` | high | Same well reported twice for one date |
| `QC010_NEGATIVE_RATE` | high | Negative production rate |
| `QC011_METER_ROLLOVER` | high | Cumulative total decreased |
| `QC012_DATE_GAP` | medium | Gap beyond the well's **own** reporting cadence |
| `QC013_DAYS_ON_RANGE` | medium | `days_on` outside 0–31 |
| `QC014_SHUTIN_PRODUCTION` | high | Not producing (`days_on` or on-stream hours = 0) but a rate is non-zero |
| `QC015_IMPLAUSIBLE_RATE` | medium | Rate exceeds the physical plausibility ceiling |
| `QC016_CUMULATE_JUMP` | medium | Implied daily rate from cumulative change is implausible |

These are **default** severities. An individual finding may be raised or lowered against the data — `QC012` fires at `medium` for a routine one-day miss and at `high` when the gap is long enough to matter, and `QC015` drops to `info` when a breach is trivially small. Severity in the record is the *judged* value; the ruleset version plus this table tell you what the floor was.

### Cadence is inferred per well

`QC012` does not assume daily reporting. It learns each well's own cadence and flags only departures from it. The same rule, on the same well, at two different magnitudes:

```
medium  2 missing day(s) against an expected 1-day cadence between 2010-02-27 and 2010-03-02
high   11 missing day(s) against an expected 1-day cadence between 2012-01-02 and 2012-01-14
```

A monthly well is not reported as missing 29 days. The suggestion field names the practical possibilities: shut in, allocated, or exported at a coarser frequency.

### Thresholds are yours to set

Physical ceilings are configurable, because a heavy oil field and a North Sea field have genuinely different plausible rates:

```bash
--ceiling-oil 50000 --ceiling-water 80000 --ceiling-gas 200000
```

### Where it gets interesting

`QC014` compares a production rate against the well's **own** median, not a global constant. On a real export:

> `ON_STREAM_HRS = 0 but 'BORE_OIL_VOL' = 105, 105% of this well's typical 100; the well cannot be producing`

That message is defensible in a review because it names the reference population.

---

## 9. The audit record

Every run emits one JSON document:

```json
{
  "tool": "haql-qc",
  "tool_version": "0.4.1",
  "ruleset_version": "1.2.0",
  "input":  { "path": "...", "sha256": "...", "rows_read": 15634, "wells_seen": 7 },
  "config": { "ingest": {...}, "units_declared_by_file": {...}, "granularity": "daily" },
  "summary": { "by_severity": {...}, "by_rule": {...} },
  "issues": [ ... ]
}
```

Each finding:

```json
{
  "rule_id": "QC010_NEGATIVE_RATE",
  "severity": "high",
  "well_id": "5599",
  "date": "2008-04-23",
  "source_row": 1985,
  "column": "BORE_WAT_VOL",
  "observed": -14.19,
  "original_value": "-14.19",
  "expected": ">= 0",
  "message": "negative volume in 'BORE_WAT_VOL'",
  "suggestion": "confirm sign convention before flipping; negative production volume is not physically realisable",
  "auto_correctable": false,
  "correction": "none",
  "context": { "injection": false }
}
```

Two fields carry most of the weight. **`source_row`** points into the original file. **`auto_correctable`** separates mechanical fixes from judgement calls.

**Nothing is silently changed.** A correction you can derive mechanically may be applied; anything requiring domain knowledge is reported as a suggestion for you to accept. The tool is an auditor, not a janitor.

---

## 10. Monthly data

```bash
haql-qc --ingest -i production_monthly.csv --granularity period \
        --year-column YEAR --month-column MONTH
```

Monthly exports frequently carry their own units row. The loader reads and applies it.

**Monthly totals are never divided into daily rates without producing-day information.** A month with 5000 bbl is not 167 bbl/d. Converting one to the other requires knowing how many days the well actually ran, and inventing a divisor produces findings that look rigorous and are fiction. If the file does not say, the tool will not say it either.

**A misspelled `--well-column` produces a wall of criticals, not a usage error.** This is worth internalising because it is the most likely first-run failure:

```bash
# "Wellbore name" is the real column; NPD_WELL_BORE_CODE is not
haql-qc --ingest -i monthly.csv --well-column NPD_WELL_BORE_CODE \
        --date-column DATEPRD --granularity period -r out.json
```

```
rows=526 wells=0 issues=526
  critical=526 high=0 medium=0 low=0 info=0
```

All 526 rows are `QC001_MISSING_WELL` — *"row has no well identifier; cannot be attributed"*. The override silently accepted a column that does not exist, so every row lost its well. Read the summary line before reading the findings: `wells=0` on a file you know contains wells is a column-name problem, not a data problem. `--explain` shows exactly which columns were resolved.

---

## 11. Exit codes

| Code | Meaning |
|---|---|
| 0 | Ran successfully |
| 1 | Findings at or above `--fail-on` |
| 2 | Usage error — bad column, unreadable file |
| 3 | `--require-license` set and license not satisfied |

`--fail-on` defaults to `never`, so the tool reports without breaking a pipeline. Set `--fail-on high` to gate CI on the serious findings.

---

## 12. A worked example

Four rows, three deliberate defects:

```csv
WELL,DATEPRD,BORE_OIL_VOL,BORE_WAT_VOL,BORE_GAS_VOL,ON_STREAM_HRS
25/1-A-1,2024-01-01,100,50,2000,24
25/1-A-1,2024-01-02,-5,50,2000,24
25/1-A-1,2024-01-03,105,52,2050,0
25/1-A-2,2024-01-01,200,90,3000,24
```

```bash
haql-qc --ingest -i tiny.csv \
        --declare-unit BORE_OIL_VOL=Sm3 \
        --declare-unit BORE_WAT_VOL=Sm3 \
        --declare-unit BORE_GAS_VOL=Sm3 \
        -r audit.json
```

```
rows=4 wells=2 issues=4
  critical=0 high=4 medium=0 low=0 info=0
```

```
[high] QC010_NEGATIVE_RATE      25/1-A-1 2024-01-02 row=4  negative volume in 'BORE_OIL_VOL'
[high] QC014_SHUTIN_PRODUCTION  25/1-A-1 2024-01-03 row=5  ON_STREAM_HRS = 0 but 'BORE_OIL_VOL' = 105, 105% of this well's typical 100; the well cannot be producing
[high] QC014_SHUTIN_PRODUCTION  25/1-A-1 2024-01-03 row=5  ON_STREAM_HRS = 0 but 'BORE_WAT_VOL' = 52, 104% of this well's typical 50; the well cannot be producing
[high] QC014_SHUTIN_PRODUCTION  25/1-A-1 2024-01-03 row=5  ON_STREAM_HRS = 0 but 'BORE_GAS_VOL' = 2050, 102% of this well's typical 2000; the well cannot be producing
```

Note what did **not** fire. The date gap between `01-01` and `01-02` produced nothing, because 1-day cadence is what this well is doing. And row 2 has an uptime of 24 with a negative oil volume — that is one finding, not two, because the negative rate is the root cause.

---

## 13. Real dataset

Norwegian Continental Shelf daily production, 7 wells, 15,634 rows:

| Rule | Count | Severity split |
|---|---|---|
| `QC012_DATE_GAP` | 38 | 4 high, 34 medium |
| `QC014_SHUTIN_PRODUCTION` | 38 | 4 high, 34 info |
| `QC010_NEGATIVE_RATE` | 4 | 4 high |
| **Total** | **80** | **12 high, 34 medium, 34 info** |

The severity splits carry the argument for the whole design. All 38 shut-in contradictions were found. Thirty-four of them were demoted to `info` because the rate was small against that well's own history — real, but not a finding worth a review meeting. Suppressing them entirely would have been a lie; flagging all 38 as high would have trained people to ignore the flag. Same for the date gaps.

Four negative water rates stayed high: a production volume of −14.19 Sm3 is not physically realisable regardless of magnitude.

The same field's monthly export (526 rows, 7 wells) produces **zero** findings. Two things are true at once there: the monthly file is clean, and the daily-specific rules have nothing to bite on because monthly totals have no daily structure to check. Read a zero-finding report as evidence about the data, never as evidence the tool ran. Check `rows`, `wells`, and `by_rule` in the summary before you trust the absence of findings.

---

## 14. Python API

The audit path returns rows, columns, and a partially-filled report:

```python
from haql_qc import load_production_csv, run_all

rows, columns, report = load_production_csv("production.csv")
report.extend(run_all(rows, columns))

for issue in report.issues:
    print(issue.severity.value, issue.rule_id, issue.well_id, issue.date)
```

`run_all` takes `rule_ids`, `ceilings`, and `unit_declarations` as keyword arguments if you want to run a subset or set thresholds in code.

The ingest path is separate. `ingest_file` hands you the structured material; `load_any` is the shorthand that hands you rows ready for `run_all`:

```python
from haql_qc.ingest import ingest_file, load_any, detect

result = ingest_file("production.xlsx")
print(result.detection.format, "|", result.detection.reason)
print(result.source_sha256)          # the original file, not a conversion
print(result.schema.unresolved)      # roles the mapper would not guess

# rows, columns, report -- the shape run_all expects
rows, columns, report = load_any("production.xlsx")
report.extend(run_all(rows, columns))

# detect() on its own: ask what a file is without reading it
info = detect("allocation_report.pdf")
if not info.supported:
    print(info.unsupported_reason)
# PDF is a document, not a table. Export the data to CSV or XLSX first.
```

`IngestResult` carries `csv_text`, `detection`, `schema`, `table`, `source_path`, `source_sha256`, `role_overrides`, and `warnings` — the same material the CLI turns into an audit record, if you would rather build that yourself.

`ingest_file` also takes `well_column`, `date_column`, `year_column`, `month_column`, `unit_declarations`, `sheet`, `member`, and `limits` as keyword arguments, mirroring the CLI flags.

Key ingest types: `Detection`, `Table`, `SchemaMap`, `RoleAssignment`, `IngestResult`, `Cadence`.

---

## 15. What this tool does not do

Stated plainly, because these gaps are where misuse happens.

- **It does not forecast, model, or reserve.** No decline curves, no material balance, no type curves.
- **It does not read simulation decks.** See §5. Structure matters and CSV would destroy it.
- **It does not know your field's history.** It cannot tell you a shut-in is expected because you told it once in 2019. Findings are evidence, not conclusions.
- **It does not infer units.** See §7.
- **It does not auto-correct judgement calls.** See §9.
- **It does not clean quietly.** Every decision is in the record.

---

## 16. Reference

```
haql-qc [options]

Input
  -i, --input PATH          production export to audit
      --ingest              detect format and map schema automatically
      --sheet NAME          worksheet in an .xlsx workbook
      --member PATH         file inside a .zip
      --convert PATH        write canonical CSV here and exit
      --explain             print inferred column mapping as JSON
      --full-paths          record the absolute input path in the report
                            instead of just the basename (off by default, so a
                            shared report does not disclose your home dir)

Schema overrides
      --well-column NAME
      --date-column NAME
      --year-column NAME    for --granularity period
      --month-column NAME
      --declare-unit COL=UNIT     repeatable, required for unit-aware rules

Rules
      --rule ID             run only this rule (repeatable)
      --list-rules          print the ruleset and exit
      --ceiling-oil N
      --ceiling-water N
      --ceiling-gas N
      --fail-on LEVEL       critical|high|medium|low|info|never

Output
  -r, --report PATH         write the JSON audit record
      --format {json,jsonl}

Licensing
      --license-file PATH
      --license-status      print status as JSON, exit 3 if invalid
      --require-license    refuse to run unlicensed

Other
      --version             print tool and ruleset version
```

**Links** — source: `github.com/No1MLEngineer/haql-qc` · package: `pypi.org/project/haql-qc` · terms: `LICENSE` in the repository

---

*haql-qc 0.4.1 · ruleset 1.2.0 · 237 tests. The ruleset version is the one to quote in a review; it is what makes a finding's meaning reproducible.*