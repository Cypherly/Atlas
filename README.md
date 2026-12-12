# Cypherly Labs Atlas

Cypherly Atlas is an open-source post-quantum readiness tool. It finds where source code depends on cryptography, records evidence for each site, and helps teams plan a migration to post-quantum algorithms before the standards deadline. Apache-2.0. Static analysis needs no model account.

Read the research write-up: [Before you replace RSA, find where you use it](https://cypherly.co/blog/atlas-cryptography-inventory). It covers the 2026 lab disclosures, the Google Quantum AI paper on elliptic curve key recovery within Bitcoin block times, how the dashboard works, and the four-model benchmark.

## Benchmark

We ran the same 205 input paths from CryptoAPI-Bench through four models. 179 cases were graded.

| Model | Vulnerable cases found | Safe cases cleared | Overall accuracy |
|---|---:|---:|---:|
| gpt-4.1 | 137 / 142 | 34 / 37 | 95.5% |
| gpt-4.1-mini | 137 / 142 | 33 / 37 | 95.0% |
| gpt-6.2-sol | 127 / 142 | 35 / 37 | 90.5% |
| gpt-4o-mini | 111 / 142 | 29 / 37 | 78.2% |

Each model ran once and judged its own claims. A detection required a supported claim identifying the expected issue in a matching source file. The corpus measures Java cryptographic API misuse, not PQC detection accuracy. Full case grades, findings and method: [benchmarks/cryptoapi-bench/2026-12-09](https://github.com/Cypherly/Atlas/tree/main/benchmarks/cryptoapi-bench/2026-12-09).

## Start locally
 
Clone the repository and start the sample dashboard:

```bash
git clone https://github.com/Cypherly/Atlas.git
cd Atlas
./run-workspace demo
```

Use Ctrl+C to stop the dashboard before switching to your own repository.

On Linux with Python 3.10+, Go and a running Docker Engine accessible to your user:

    ./run-workspace /absolute/path/to/repository

Open http://127.0.0.1:8765, choose New scan and select local path. Enter a dot to scan the selected repository. Name the project and open its overview. For a first run, use ./run-workspace demo. The first build needs network access for the pinned Python image. The scanner container runs without network access, as a non-root user with a read-only root filesystem. Files must be readable by the scanner user. Keep the dashboard on loopback for individual use.

For just the static report, run python3 atlas.py /path/to/repository --format json. The CLI needs Python only. Building the optional Go helper enables Go caller tracing. Pinned GitHub and GitLab import, pasted source, evidence views, section threat models, review and adjudication are available through the dashboard.

## Review and migration

Start with coverage gaps, then inspect source sites and the value reaching each operation. In Threat graph, model a section and review its quantum exposure. In Overview, expand each worklist entry to inspect the conditions and evidence. Confirm production configuration, dependent consumers and data lifetime with the system owner before choosing migration order.

Model review is optional and may incur provider charges. Choose AI settings in the header, paste your OpenAI API key, and select Apply settings. For a compatible provider, expand Endpoint and model to change both values, or set OPENAI_API_KEY in your own server environment. Each review prompts before sending source. A section review can include selected source and related files. Automated redaction is best effort. Confirm your provider is approved for the repository. Scan workers do not receive model keys.

Saved projects include source excerpts in ~/.local/state/cypherly-atlas/projects.sqlite3. Set STATE_DIRECTORY to use another private location. Choose a directory outside the scanned repository. Accounts share the workspace. Operate separate instances for different trust groups.

## Reports

Evidence JSON retains static findings and coverage. CycloneDX 1.6 inventories distinct algorithms. Malaysia and Europe worksheets track source matches and owner actions. NACSA Table 2 is a draft with one candidate per source match, including imports and mentions. The system name defaults to the repository name. Verify actual operations, consolidate duplicate evidence, and complete function, library, key length, purpose and agility. Keep deployment evidence and approvals alongside your finished assessment.

Run python3 fixture-checks.py for portable regressions. The upstream-line benchmark uses platform-specific system headers and library sources. The public Benchmark6 demonstration illustrates findings in a Java test corpus. Its misuse benchmark does not measure PQC detection accuracy.
