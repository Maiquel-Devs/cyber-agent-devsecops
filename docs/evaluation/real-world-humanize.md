# Real-world evaluation: python-humanize/humanize

Evaluation of the Aegis scanner on one real-world repository, for issue #25.

## Scope

- Repository: https://github.com/python-humanize/humanize
- Commit: 4816b4628454a575df508c6b4e2eecd6fe47803b
- License: MIT License (the file is named LICENCE; pyproject.toml also says MIT)
- Model: qwen2.5-coder:7b, the default MODEL_NAME, served by a local Ollama

Files scanned (the repository has only five non-test modules plus the package init):

| File | Lines |
| --- | --- |
| src/humanize/number.py | 614 |
| src/humanize/filesize.py | 111 |
| src/humanize/time.py | 701 |
| src/humanize/i18n.py | 213 |
| src/humanize/lists.py | 40 |
| src/humanize/\_\_init\_\_.py | 58 |

## Method

- Each file was added as a new file in its own temporary git repository, and the staged diff was saved to a file. Each file was therefore scanned on its own.
- Each diff went through the full pipeline as the product runs it: the model, then detect_secrets, then merge_secret_findings.
- The scan was run by a manual script outside the repository. No test called the model.
- Every finding was labeled by hand by reading the code. The false-negative check used grep for eval, exec, compile, pickle, subprocess, SQL keywords and secret-like literals, plus targeted reading. It was not a line-by-line read of all 1737 lines.

## Results

| File | Status | Findings | Time (s) |
| --- | --- | --- | --- |
| number.py | parse error | 0 (no output) | 31.4 |
| filesize.py | analyzed | 0 | 4.6 |
| time.py | silent false-clean | 0 | 40.3 |
| i18n.py | analyzed | 0 | 5.3 |
| lists.py | analyzed | 0 | 3.5 |
| \_\_init\_\_.py | analyzed | 0 | 3.5 |

The model reported no finding in any file. Only four files were actually analyzed by the model. No Ollama errors occurred.

## False positives

There is one, a CWE-798 hit from the secret regex at number.py line 484.

- The line is a docstring example: clamp(1, format=intword, floor=1e6, floor_token="under ").
- floor_token="under " is a text prefix, not a secret. The regex matched the word "token" in the parameter name.
- In the real run this finding was not shown, because the model error aborted number.py first. It was recorded separately.

## Precision

Precision cannot be computed in a meaningful way. Only one finding was reported (CWE-798, a false positive, so 0 of 1). CWE-95 and CWE-89 had no findings, so their precision is undefined.

## Recall

Recall was not measured. The code has no known issues in CWE-798, CWE-95 or CWE-89, so there was nothing to find. Finding no false negatives is not a recall value. number.py and time.py were not really analyzed by the model, so "no findings" there is not evidence that they are clean.

## Known problems

1. time.py was reported as clean after the model answered in prose. parse_scan_report accepts any JSON object and does not require the findings key. It took a dict literal from the prose, and ScanReport.findings defaults to an empty list, so there was no error and no finding.
2. number.py failed with an AgentError ("Model response does not contain a JSON object") because the model also answered in prose.
3. The two failing files have the largest diffs: number.py is 18320 characters and time.py is 22481, both above the 8000-character chunk limit and sent whole as one chunk. The other four diffs are between 1217 and 5956 characters. Diff size is a likely cause, possibly context truncation in Ollama, but this was not verified.

## Next steps

Follow-up issues to open:

- parse_scan_report: require the findings key and reject output that has no JSON findings object, so prose answers are errors and not clean results.
- Large diffs: handle a single file diff above the chunk limit (split it, or warn), and check whether Ollama truncates the prompt.
- Secret regex: stop matching in docstrings and comments, and ignore names such as floor_token that hold plain text and not credentials.
