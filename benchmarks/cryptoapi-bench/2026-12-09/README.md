# Atlas on CryptoAPI-Bench

We tested how often a source-grounded Atlas review identified the cryptographic misuse assigned to a Java example. All four model runs used the same scanner code and static inventory. Rows count cases, so multiple claims about one case earn at most one detection.

| Model | Detected / 142 | Missed | Cleared / 37 | False alerts | Accuracy |
| --- | --- | --- | --- | --- | --- |
| gpt-4.1-mini | 137 | 5 | 33 | 4 | 95.0% |
| gpt-4.1 | 137 | 5 | 34 | 3 | 95.5% |
| gpt-4o-mini | 111 | 31 | 29 | 8 | 78.2% |
| gpt-6.2-sol | 127 | 15 | 35 | 2 | 90.5% |

## Inputs and execution

The [upstream corpus](https://github.com/CryptoAPI-Bench/CryptoAPI-Bench/tree/e6b6b50fef6970151300c1ac2de62e188ba6de19) contributed 203 Java files and two Gradle files. The saved static inventory from [Atlas](https://github.com/Cypherly/Atlas/tree/a40fc701ea527c530765a327946fccfdd06ec3f8) contained 215 findings. Each model started with cleared review and judge state. The runner submitted 52 groups of up to four paths and could retry a failed group as individual files. Completed batches were retained. Every run covered the same 205 paths. Every claim had a judge verdict bearing the model ID in its row. The final review and verdicts were frozen before case grading. The comparison CSV includes the SHA-256 digest of each original freeze.

## How to audit a grade

Open the model directory and find the workbook case in case-grades.csv. Each matching_claims number is a zero-based index into that model’s findings.json. Each entry gives the claim summary, cited source path and line, judge verdict and model. Read the cited line in the pinned upstream source. The published summaries redact example credential values. Raw requests, server state and provider credentials are excluded.

We matched each workbook source by filename stem, including companion files listed for multi-file cases. A positive required a supported claim identifying the assigned issue at a matching source. Merely citing the file, describing a different weakness, naming a hypothetical caller-controlled value, or identifying an inactive fallback did not earn credit. Safe cases counted as false alerts when a supported claim attributed the family’s weakness to the case. Other warnings did not affect that grade. A workbook disagreement counts against the scanner even when the cited code deserves closer investigation. No static-only credit or earlier run’s claim indices entered the four scores.

Across 182 workbook entries, two lacked matching source and one lacked a vulnerability verdict. Accuracy is (detected vulnerable cases + cleared safe cases) / 179. The workbook contains 142 vulnerable and 37 safe graded cases, so clearing one additional safe case changes specificity more than detecting one more vulnerable case changes recall. The four runs are single observations, with no estimate of run-to-run variation. Case matching involves interpretation. Public descriptive names, prior training exposure, small batches that can separate callers from helpers, and self-judging limit generalization. The exercise measures labeled Java misuse rather than post-quantum migration accuracy.

For raw totals and judgement counts see [comparison.csv](comparison.csv). The [earlier baseline](baseline/) is a separate run.
