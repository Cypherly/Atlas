# Cypherly Labs Atlas

Find cryptographic dependencies in source, review quantum exposure, and plan migration. Apache-2.0. Static analysis needs no model account.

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
