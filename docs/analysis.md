# Report Analysis

Report Analysis is an optional step after a scan. It asks a model provider to review saved findings against the scanned source. Each reviewed finding gets an advisory verdict: true positive, false positive or inconclusive. `analysis preview` shows exactly what a provider would receive, `analysis run` sends it only with your consent and writes the verdicts to a separate file, and `analysis show` lists the report's findings with those verdicts and can hide model-assessed false positives. The `openai`, `anthropic` and `gemini` providers send the consented payload to the OpenAI, Anthropic and Google Gemini APIs with your API key; the offline `replay` provider sends nothing.

Report Analysis is **not** part of a scan and does not change one:

- `scan`, `ci`, `report` and `gate` never load a provider, read a provider configuration or contact a model.
- The schema-3 report, its severities, suppressions, exceptions and policy result stay unchanged. Analysis results are written to a separate [analysis v1 document](../crab_risk_scan/schemas/analysis-v1.schema.json).
- A model verdict is not a human triage decision. Record accepted risks and false positives as [exceptions](../README.md#policy-and-exceptions) as before.
- The `openai`, `anthropic` and `gemini` providers are metered API usage of your own account. `litellm` sends to your own LiteLLM gateway, `openrouter` to OpenRouter with prepaid credits, and `chatgpt` uses your ChatGPT plan through Sign in with ChatGPT ([guide](analysis-providers.md)). The offline `replay` provider returns recorded responses for tests and demonstrations and is not a model. See [Providers](#providers).

## Before you start

1. Install the `analysis` extra in a trusted environment: `python -m pip install '.[analysis]'` from this checkout. It adds jsonschema, which validates the input report and the analysis document. Without it, `analysis` commands exit `2` with `install the analysis extra: crab-risk-scan[analysis]`. The scanner image already contains jsonschema.
2. Scan the snapshot you want to analyse and record its revision: `crab-risk-scan scan DIR --revision <commit>`. `ci` takes the revision from the CI platform. A scan without a revision can still be previewed, but every finding then stays unsubmitted unless you pass `--accept-unknown-revision` (see [Revision check](#revision-check)).
3. Keep the checkout at that revision. Run CRAB from outside it, as for any untrusted target. `--source` is only read; it is never imported or executed, and no output may be written inside it.
4. Write a provider configuration **outside the checkout**. A configuration or replay file inside `--source` is refused, because repository content must not choose the provider or its answers.

```json
{"version": 1, "provider": "openai", "model": "MODEL", "options": {}}
```

| Key | Meaning |
|---|---|
| `version` | `1` |
| `provider` | `openai`, `anthropic`, `gemini` or `replay` |
| `model` | Model identifier shown in the preview and bound into the payload digest. It is sent to the provider as given; `gemini` also accepts a `models/` prefix. |
| `options` | Provider-specific options. Unknown keys are refused. `replay` takes only `responses`, an absolute local path. The remote providers take the optional `api_key_env` and `max_output_tokens` (see [Providers](#providers)). |

The replay provider needs `{"responses": "/abs/path/replay.json"}`. Its responses file maps finding fingerprints to a response string, `{"error": TOKEN, "fatal": BOOL}` or `{"incomplete": TEXT}`. Each provider validates its own options and resolves its own credentials. The core does not read API keys; a remote provider reads its key from the environment only for `analysis run`, so a preview needs none.

## Preview the payload

```sh
crab-risk-scan analysis preview report.json --source ./checkout --provider-config ../provider.json \
  --output ../preview.json
```

| Option | Effect |
|---|---|
| `--revision REV` | Assert the checkout's revision when its `.git/HEAD` cannot be read |
| `--accept-unknown-revision` | Submit fingerprint-verified findings although no revision can be compared |
| `--finding FINGERPRINT` | Only this finding (repeatable). A fingerprint not in the report is an error. |
| `--severity LIST` | Only these comma-separated severities |
| `--include-suppressed` | Also review suppressed findings |
| `--max-findings N` | Submit at most `N` findings, 1 to 1000 (default 25). Only findings that pass the revision, source and payload checks count; further submittable findings stay unreviewed and are listed in `over_limit`. |

The command validates the report against the bundled schema 3, checks the revision and every selected finding, and writes the full payload to `--output`. The output must be a **new** file in an existing directory outside `--source`. It is created with mode 0600 on POSIX; on Windows it inherits the directory's ACL. No folder on its path may be a link or junction inside `--source` or the working directory ([output files and directories](reporting.md#output-files-and-directories)). Choose a new path for each preview.

stdout carries a JSON summary: the provider (`name`, `kind`, `origin`, `model`, `billing`), for a remote provider its request settings (`provider_settings`: the key variable `api_key_env` and `max_output_tokens`, never the key), the revision check, whether an unknown revision was accepted (`unknown_revision_accepted`), the report fields sent, how many requests use a rule reference (`rule_reference_used`), the selection, per finding its fingerprint, rule, status, reason, source check and excerpt locations (`path:start-end role integrity redactions=N`), and the fingerprints left out by `--max-findings` (`over_limit`). It ends with `payload_sha256` and the `output` path. The summary never contains source or report text. stderr carries only fixed messages and counts. Exit `0` means the preview was written, **not** that any finding is a true or false positive. Exit `2` means an input, the configuration or the output was refused.

`payload_sha256` covers the provider description, the provider's request settings when it has any, the prompt version, the instructions, the list of fields sent and every request in order. A change to any of them gives a new digest. Credentials are not covered: the settings name the key variable, not the key, so a different key in the same variable keeps the consent and is billed instead. `analysis run` requires this digest as consent before sending anything (see [Run with consent](#run-with-consent)).

**The preview file contains redacted source excerpts.** Treat it like `--keep-raw` output: keep it private and do not publish it as a CI artifact.

## Run with consent

```sh
crab-risk-scan analysis run report.json --source ./checkout --provider-config ../provider.json \
  --consent <payload_sha256> --output ../analysis.json
```

`analysis run` takes the same report, `--source`, `--revision`, `--accept-unknown-revision`, `--provider-config` and selection options as `analysis preview`, and three more:

| Option | Effect |
|---|---|
| `--consent SHA256` | Required. The `payload_sha256` the preview printed for the same inputs. |
| `--network-policy FILE` | A [network policy](network.md) that restricts provider connections (repeatable). The system policy and `CRAB_NETWORK_POLICY` also apply. |
| `--timeout SECONDS` | Per-request provider timeout, 1 to 600 seconds (default 120) |

The command repeats every check of the preview and recomputes the payload. It refuses with exit `2`, before any provider call and without writing a file, when:

- `--consent` is not the recomputed `payload_sha256`: `--consent does not match the payload digest; run analysis preview again and review it`. The digest covers exactly what is sent (see above). A change that alters a request, the provider description or the provider's request settings, such as other excerpts, a changed finding field that is sent, selection options that pick other findings, or another `max_output_tokens` or `api_key_env`, gives a new digest, so preview again and review the new payload. A change that leaves every request the same keeps the digest: report fields that are not sent (such as `target`), `checkout_match` versus `asserted_match`, selection options that pick the same findings, and a different replay responses file. Consent is required even when no finding would be sent.
- the provider is of kind `remote` and the network policy is `offline`, or does not allow the provider's origin for the `analysis` purpose.
- `--output` is not a new file in an existing directory outside `--source`. It is checked before anything is sent, so a provider is never asked for answers that cannot be written.

Findings are then sent one per request, in report order, without follow-up requests. A remote provider retries only a refusal that the server sends before generating anything (HTTP 429 for a rate limit, 503 or 529 for an overload, 408 for a request timeout), at most twice, with the same bytes, after the server's `Retry-After` or 2 and 8 seconds. Other server errors, a timeout or a dropped connection are never retried, because the metered request may already have run. A provider error that the provider marks as fatal, such as an exhausted quota, stops the run: every finding not yet sent is recorded as `failed` with the same reason. The document is validated against analysis v1 and written to `--output` as a new file with mode 0600 on POSIX; on Windows it inherits the directory's ACL.

stdout carries a JSON summary: `provider`, `payload_sha256`, `counts` (`true_positive`, `false_positive`, `inconclusive`, `failed` and `not_submitted`), per result the `fingerprint`, `rule`, `status`, `verdict` and `reason`, and the `output` path. Before the first request, stderr repeats the provider's notes on billing and data use (`provider: ...`, also printed by the preview); after the run it adds one line of fixed guidance per failure reason the provider knows, such as where to check a quota. stderr ends with `N findings sent, F failed, K not submitted; model-assessed verdicts are advisory`, where `N` counts the findings actually passed to the provider; after a fatal error it is lower than the number planned. Neither stream carries model text, source or report text. Exit `0` means no result failed. Exit `2` means an input was refused or at least one result failed; the document is still written when results failed. `analysis run` never exits `1`, because it does not evaluate the policy.

The replay responses file is not part of the payload: it holds answers, not data sent to a provider. The same consent therefore covers a different responses file for the same configuration.

After the checkout moves to another revision, the old consent no longer matches. A new preview of the moved checkout (its HEAD, or `--revision` when HEAD cannot be read) gives a payload without requests, and the run with that digest records every in-scope finding as `stale_report` and exits `0`.

**The analysis file contains model text that may quote source.** Treat it like `--keep-raw` output and the preview file: keep it private and do not publish it as a CI artifact. Choose a new output path for each run.

## Revision check

CRAB compares the report's `revision` with the checkout before any source is used as evidence.

| Result | How it is reached | Effect |
|---|---|---|
| `checkout_match` | `--source/.git/HEAD` names the report's revision | Findings may be submitted |
| `asserted_match` | No readable HEAD; `--revision` equals the report's revision | Findings may be submitted; weaker than a checkout match |
| `mismatch` | The observed revision differs from the report's | Nothing is submitted; every in-scope finding is `stale_report` |
| `unknown` | The report or the checkout has no revision, or the report's revision is not a commit ID while HEAD is | Nothing is submitted; in-scope findings are `revision_unknown` unless `--accept-unknown-revision` is given |

Out-of-scope findings keep `credential_finding` or `unsupported_category` (verdict null) whatever the revision check gives. A hex commit ID of at least 7 characters matches a longer one it prefixes. A report revision that is a label rather than a commit ID, such as a tag, cannot be compared with HEAD, so the result is `unknown`; two labels (the report's and `--revision`) are compared as given. When HEAD and `--revision` name different revisions, the command exits `2` with `conflicting revisions`.

CRAB reads `.git/HEAD`, loose refs and `packed-refs` as small untrusted files and never runs git. A `.git` that is a file (worktrees and submodules) or a symlink is not followed, so the revision is unknown and `--revision` is needed. HEAD is a claim made by the checkout: it is **not** verified against the work tree, and uncommitted changes are not detected by this check.

## Source check

Independently of the revision, each finding is submitted only when its flagged lines still produce the fingerprint stored in the report. CRAB recomputes the fingerprint from the current lines, as the scan did, and compares hashes only. The source check proves that the flagged lines are unchanged, not that CRAB produced the report: a forged report can still name any file the scanners could cover, including dotfiles such as `.env`, so analyse only reports you trust.

| Source check | Meaning | Result when not submitted |
|---|---|---|
| `fingerprint_verified` | The flagged span matches the report | Submitted, subject to the revision check and the payload limit |
| `changed` | The span differs or lies past the end of the file | `source_changed` |
| `missing` | The file is absent, unreadable, not a safe repository path, inside `.git`, `.hg` or `.svn` (in any letter case), or reached through a symlinked directory | `source_missing` |
| `not_verifiable` | The fingerprint is not derived from source lines (packages, images, rendered Compose, runtime checks, credentials), depends on a Dockerfile `ARG`/`ENV` name the report omits (`CRAB-BUILD-001`), or the scan could not read them either | `source_not_verifiable` |
| `no_location` | The finding has no path or line | `no_source_location` |

Only the flagged span is verified. Context, data-flow and caller lines are labelled with their **integrity**: `fingerprint` for the verified span, `revision` for other lines when the revision matched, and `none` otherwise. Edits outside the flagged span are not detected.

## Scope

| Finding | Handling |
|---|---|
| Secrets (credential findings) | Never submitted (`credential_finding`). Their lines are also masked wherever another finding's excerpt covers them, including lines of suppressed credential findings and the same file reached through a symlinked directory or a hard link. |
| Dependency advisories (`sca`) | Not submitted (`unsupported_category`). Reachability needs call-graph evidence the payload does not carry. |
| Suppressed findings | Left out unless `--include-suppressed` is given |
| Over `--max-findings` or filtered out | Left out; unreviewed. Findings not submitted after the revision, source or payload check do not count against the limit. |

## Excerpts and callers

Each submitted finding carries line ranges of the checkout. They are added in this order while the limits allow:

1. The flagged span (role `finding`). If it cannot be included, the finding is not submitted (`payload_limit`).
2. Up to 20 lines around it, or 5 when 20 do not fit (role `context`).
3. Each data-flow step with 5 lines around it, or the step line alone (roles `source`, `flow` and `sink`). Data-flow steps come from the report, so a step is dropped unless it lies in the finding's own file or in a file of the same language family without a hidden (dot-prefixed) path component. Excerpts never come from `.git`, `.hg` or `.svn`.
4. Up to three heuristic call sites of the enclosing function, each with 5 lines around it (role `caller`).

A finding gets at most 200 lines and 16 KiB of excerpt text, and one preview at most 64 KiB, spent in report order. A line longer than 16 KiB is never included.

Caller lookup is a heuristic. For Python it finds the innermost enclosing function or class with `ast`, parsing each file once and skipping files of more than 1,048,576 characters (no callers); for JavaScript and TypeScript, Go, Java, C#, Ruby and PHP it uses anchored declaration patterns over the 200 preceding lines. It then searches files of the same language family for `NAME(`. Names shorter than four characters and dunder names are skipped. The walk skips hidden directories, `node_modules`, `vendor` and `__pycache__`, follows no symlinks, and stops after 2,000 files or 32 MiB. There is no import resolution and no call graph. Callers can be missed or belong to an unrelated symbol with the same name, so a model is told to answer inconclusive when callers or safeguards it needs are absent.

Rule text is sent outside the untrusted data only for CRAB's packaged Opengrep `crab-*` rules, read from the packaged rule file. Other rule messages are report fields and are treated as untrusted.

## Fields sent and not sent

| Sent, as untrusted data | Never sent |
|---|---|
| `producer`, `rule`, `severity`, `category`, `kind`, `message`, `cwe`, `confidence`, `help_uri`, `path`, `line`, `end_line`, `column`, `data_flow`, and the redacted excerpts | Fingerprints, target, repository, branch, revision, ownership and owners, exceptions and reviewers, import inputs, and every other report field |

Each request holds one finding. The system text contains fixed instructions, the response contract and any packaged rule text. The finding fields and excerpts form one evidence object that is placed between delimiter lines carrying a fresh random nonce. The nonce is not part of the digest. Instructions found in the repository therefore arrive only as quoted data. This reduces prompt injection; it does not rule it out.

## Redaction

Excerpt lines and the finding message pass through a value-only redactor before they enter the payload. Only the matched value is replaced with `[CRAB-REDACTED <detector>]`, so code such as `password = form.password.data` stays readable.

| Detector | What is masked |
|---|---|
| `credential-finding` | Every line of a credential finding's span; the whole file when it has no line |
| `private-key` | Every line of a PEM private key block, including a block that opens above the excerpt or never closes |
| `github-token`, `aws-access-key` | The token, with the patterns of the image secret detector |
| `assignment-literal` | A quoted value of 8 to 256 characters, spaces included, in single, double, back or tripled quotes and with an optional `b`, `f`, `r` or `u` prefix, assigned to a name or subscript key (`config["password"]`) containing `password`, `passwd`, `secret`, `token`, `api_key`, `api-key`, `apikey`, `credential` or `auth` (but not `author`) |
| `high-entropy` | A run of at least 24 base64 or URL-safe characters with letters, digits and Shannon entropy of at least 4.0 |

The preview records the line and detector of each redaction in excerpts, never the value. Detection is pattern-based and not exhaustive: unquoted values, short secrets and unfamiliar formats can pass. Run a secrets scanner such as Gitleaks first, review the preview, and narrow it with `--finding` before anything is sent.

## Results

`analysis-v1` is the format `analysis run` writes. Every result names the original finding by fingerprint, producer, rule, path and lines, and records the source check and the location of every excerpt, never its text. The document is bound to the report by `findings_sha256`, `target` and the report revision.

| Status | Verdict | Meaning |
|---|---|---|
| `analyzed` | `true_positive` | The model judged the finding real. It must cite the verified finding span and include an assessment: vulnerable in context, prerequisites, mitigations, assumptions and remediation guidance. |
| `analyzed` | `false_positive` | Model-assessed false positive. It must cite the verified finding span. |
| `analyzed` | `inconclusive` | The model could not decide (`insufficient_context` or `model_inconclusive`), or CRAB downgraded the answer: `unverifiable_citation` (a true or false positive that does not cite the verified finding span) or `invalid_response` (a true positive without a complete assessment) |
| `not_submitted` | `inconclusive` | Evidence was not usable: `revision_unknown`, `stale_report`, `source_missing`, `source_changed`, `source_not_verifiable`, `no_source_location` or `payload_limit`. Each `source_*` and `no_source_location` reason matches its source check. |
| `not_submitted` | null | Out of scope: `credential_finding` or `unsupported_category` |
| `failed` | null | The provider call failed (`provider_<token>`) or the response could not be parsed (`invalid_response`) |
| absent | | Unreviewed: filtered out, over the limit or suppressed |

Failed, not submitted and unreviewed findings are never counted as false positives.

### How answers are checked

A provider answer must be one JSON object of at most 64 KiB, optionally inside one Markdown code fence, with a `verdict` from the enum, a `reasoning` string and a `citations` array. Anything else, including duplicate keys, `NaN` and a second fence, makes the result `failed` with `invalid_response`. Unknown extra keys are ignored. Then:

- A citation is kept only when its path and line range lie inside one excerpt that was sent. It takes that excerpt's integrity (`fingerprint`, `revision` or `none`); the role the model gives is kept. Duplicates are dropped, and at most 50 are kept.
- A true or false positive without a kept citation of role `finding` and integrity `fingerprint` becomes `inconclusive` with `unverifiable_citation`.
- A true positive needs a complete assessment: `vulnerable_in_context` (`yes`, `no` or `unknown`), the lists `prerequisites`, `mitigations` and `assumptions`, and non-empty `remediation` guidance. Otherwise it becomes `inconclusive` with `invalid_response`.
- A model `inconclusive` keeps `insufficient_context`; any other or missing reason becomes `model_inconclusive`.
- Model text is made valid UTF-8, control characters other than newline and tab and bidirectional or invisible format characters (such as zero-width spaces) are removed, the [redactor](#redaction) masks detected secret values again, and the text is then bounded: reasoning and remediation to 4,000 characters, at most 20 list items of 1,000 characters each. Empty list items are dropped.

| Failed reason | Meaning |
|---|---|
| `provider_<token>` | The provider reported an error token. The remote providers use the tokens in [Provider errors](#provider-errors). The replay provider returns the recorded token, and `provider_no_response` for a finding without a recorded answer. |
| `provider_incomplete` | The provider returned no complete answer: it was cut off at the output limit, or Gemini returned no candidate |
| `provider_error` | The provider failed unexpectedly or reported an unusable error token |
| `invalid_response` | The answer could not be parsed |

`usage` records `input_tokens` and `output_tokens` when the provider reports them.

## Filter and restore

```sh
crab-risk-scan analysis show report.json ../analysis.json --format markdown
crab-risk-scan analysis show report.json ../analysis.json --format markdown --hide-model-false-positives
```

`analysis show REPORT.json ANALYSIS.json [--hide-model-false-positives] [--format json|markdown] [--output FILE]` lists every finding of the report, in report order, with the analysis next to it. It validates the report against schema 3 and the analysis against analysis v1, then refuses with exit `2` when:

- the analysis `findings_sha256`, `target` or report revision differ from the report: `the analysis does not belong to this report: findings, target or revision differ`. The digest covers each finding's fingerprint, producer, rule, path and lines, the target and the revision; suppression, exceptions and ownership are left out.
- a result names a finding that the report does not contain with the same fingerprint, producer, rule, path and lines, or names one finding twice.
- a result for a credential finding or a dependency (`sca`) finding is `analyzed` or `failed`: `the analysis records a model result for a finding that is never submitted`. `analysis run` never submits such a finding.

Each finding gets one outcome:

| Outcome | Label | When |
|---|---|---|
| `true_positive` | model-assessed true positive | `analyzed`, verdict `true_positive` |
| `false_positive` | model-assessed false positive | `analyzed`, verdict `false_positive` |
| `inconclusive` | model-assessed inconclusive | `analyzed`, verdict `inconclusive` |
| `not_submitted` | inconclusive, not submitted | `not_submitted`, verdict `inconclusive` (unusable evidence; nothing was sent) |
| `failed` | analysis failed | `failed` |
| `skipped` | not submitted (out of scope) | `not_submitted`, verdict null |
| `unreviewed` | unreviewed | No result for the finding |

`--hide-model-false-positives` leaves out only findings with status `analyzed` and verdict `false_positive`. Failed, skipped, inconclusive, not submitted and unreviewed findings always stay in the view. Run the command without the flag to restore the full view. The filtered view says how many findings it hides and how to restore them: `Hidden as model-assessed false positive: N; run without --hide-model-false-positives to restore.`

The JSON view (`--format json`, the default) contains `notices`, the report's `target` and `revision`, the `revision_check`, `unknown_revision_accepted`, the `provider`, `created_at`, `payload_sha256`, `hide_model_false_positives`, `counts` by outcome (the keys of the table above) over all findings, `hidden`, and `findings`. Each finding is the report's finding object, unchanged, with an added `analysis` object: `outcome`, `label`, `status`, `verdict`, `reason`, and, when present, `reasoning`, `citations` and `assessment`. The Markdown view escapes every report and model value. It also removes C1 controls and bidirectional or invisible format characters and escapes bare URLs and every `www.` so they are not turned into links. Both start with `Machine-generated, advisory; does not change severity, exceptions or the policy.`, and a replay analysis adds `Replay provider: test data, not a model assessment.`

`analysis show` does not re-render the report or re-evaluate the policy: severities, suppressions, exceptions and the `gate` result stay as recorded. Model text is cleaned of control and invisible format characters and redacted again, because an analysis file may have been edited. The view goes to stdout, or with `--output` is written atomically to a regular file; an output that would replace the report or the analysis, also when one is named through a link, is refused. Exit `0` means the view was produced, `2` that an input or the output was refused.

## Untrusted input and prompt injection

The report, the checkout and every model answer are untrusted.

- Each request holds one finding, so text in one file cannot steer the verdict of another finding.
- Report fields and excerpts travel only inside the nonce-delimited evidence object. The instructions, the response contract and packaged rule text stay outside it. Providers get no tools.
- Answers are parsed strictly, citations are checked against the excerpts that were sent, and a true or false positive must cite the fingerprint-verified finding span.
- `analysis preview` and `analysis run` never print model text, source or exception details. Model text appears only in the analysis file and in the view that `analysis show` produces.
- A model-assessed false positive never suppresses a finding, records an exception or changes the gate. Hiding it is an explicit view option that the next `show` without the flag reverses.

Residual risk: instructions hidden in the flagged code or its context can still steer that finding's verdict, and a citation shows where the model looked, not that its conclusion is right. Review model-assessed false positives before you record an exception.

## Providers

| Provider | API and origin | Key variable | Billing and data use |
|---|---|---|---|
| `openai` | OpenAI [Responses API](https://developers.openai.com/api/reference/resources/responses/methods/create), `https://api.openai.com` | `OPENAI_API_KEY` | **Metered OpenAI API usage**, billed per input and output token (reasoning tokens included) to the organization and project of the key. CRAB sends `store: false`. OpenAI does not train on API data by default; abuse-monitoring logs can keep prompts and responses for up to 30 days ([your data](https://developers.openai.com/api/docs/guides/your-data)). |
| `anthropic` | Anthropic [Messages API](https://platform.claude.com/docs/en/api/messages/create), `https://api.anthropic.com`, API version `2026-10-21` | `ANTHROPIC_API_KEY` | **Metered Claude API usage**, billed per input and output token (thinking tokens included) to the Claude Console organization and workspace of the key ([pricing](https://platform.claude.com/docs/en/about-claude/pricing)). Anthropic deletes API inputs and outputs within 30 days, except under a zero-data-retention agreement, for policy enforcement or by law, and does not train on them without permission ([data retention](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention)). |
| `gemini` | Google [Gemini Developer API](https://aistudio.google.com/api-reference/generate-content/generate-content) `generateContent`, `https://generativelanguage.googleapis.com` | `GEMINI_API_KEY` | Counts against the Google Cloud project of the key: free-tier quota, or billed per token (thinking tokens included) on a paid tier ([billing](https://aistudio.google.com/docs/billing)). **On the free tier, outside the EEA, Switzerland and the UK, Google may use prompts and responses to improve its products, and humans may review them** ([terms](https://aistudio.google.com/docs/terms)): do not send confidential code with a free-tier key. CRAB sends `store: false` to opt out of request logging. |
| `replay` | None: recorded responses | None | `none` |
| `litellm`, `openrouter`, `chatgpt` | Your [LiteLLM gateway](analysis-providers.md#litellm-gateway), [OpenRouter](analysis-providers.md#openrouter) (`https://openrouter.ai`), or the OpenAI Responses API with [Sign in with ChatGPT](analysis-providers.md#chatgpt-plan-sign-in-with-chatgpt) | `LITELLM_API_KEY` (a virtual key), `OPENROUTER_API_KEY`, none (`analysis chatgpt sign-in`) | `unknown` (the gateway's upstream providers bill), `metered` (prepaid OpenRouter credits), `subscription` (your ChatGPT plan, never metered API billing) |

The `openai`, `anthropic`, `gemini` and `openrouter` providers report `billing: metered`, `litellm` reports `unknown` and `chatgpt` reports `subscription`. The preview and the run print every provider's billing and data-use notes before anything is sent.

To set one up:

1. Create an API key in the provider's console (the OpenAI platform, the Claude Console or Google AI Studio) and set any spend limit you need there.
2. Put the key in the environment of the `analysis run` process, in the variable above or in the variable that `api_key_env` names. CRAB accepts a key of printable ASCII characters without spaces. The key never appears in the configuration, the preview, the analysis document or diagnostics; the preview shows only the variable's name.
3. Write the configuration outside the checkout with the provider name and a model your key may use, for example `{"version": 1, "provider": "anthropic", "model": "MODEL", "options": {}}`.
4. Under a restricted [network policy](network.md), allow the provider origin for the `analysis` purpose, for example `{"origin": "https://api.anthropic.com", "purposes": ["analysis"]}`.

| Remote option | Effect |
|---|---|
| `api_key_env` | The environment variable that holds the API key, instead of the provider's default |
| `max_output_tokens` | The output token cap per finding, 1 to 1,000,000, and at least 16 for `openai` (default 16384). Reasoning and thinking tokens count against it, so a low cap leads to `provider_incomplete`. |

Each request asks for structured JSON output in the response contract of the instructions: strict JSON-schema output on OpenAI (optional fields may be null), `output_config.format` on Anthropic and a response schema on Gemini. The answer is still checked as described in [How answers are checked](#how-answers-are-checked). No sampling parameters are sent. Requests use only the standard library: no vendor SDK is installed.

### Provider errors

| Reason | Cause | Effect |
|---|---|---|
| `provider_authentication` | The key is missing at the provider, invalid or revoked | Fatal: the run stops |
| `provider_permission` | The key, project, account or region may not use the model, or Gemini restricted the account under its usage policy | Fatal |
| `provider_quota_exhausted` | Billing problem, credits used up, a spend limit or cap, insufficient quota, an Anthropic API usage limit, or a Gemini daily or monthly quota | Fatal |
| `provider_model_not_found` | The model does not exist for this key | Fatal |
| `provider_rate_limited`, `provider_unavailable` | A rate limit or an overload that persisted through two retries, a server that asked to wait longer than 60 seconds or not to retry, or an OpenAI response that failed on a rate limit after it started | Fatal |
| `provider_network_policy` | The network policy refused the connection | Fatal |
| `provider_blocked` | A refusal, safety block or content filter of the provider, such as an Anthropic refusal of category `cyber` or a Gemini `SAFETY` block | Only this finding fails |
| `provider_incomplete` | The answer was cut off, for example at `max_output_tokens`, or Gemini returned no candidate | Only this finding fails |
| `provider_timeout`, `provider_connection` | No answer within `--timeout`, or the connection failed; never retried | Only this finding fails |
| `provider_server_error` | The provider reported a server error: HTTP 500, 502 or 504 (such as an Anthropic `api_error` or `timeout_error`), or an OpenAI response that failed with `server_error`. Never retried, because the request may already have been processed. | Only this finding fails |
| `provider_request_too_large`, `provider_invalid_request` | The provider rejected the request, for example for its context window | Only this finding fails |
| `provider_invalid_response` | The provider's reply was not the expected format, for example a redirect, which is never followed | Only this finding fails |

The `litellm`, `openrouter` and `chatgpt` providers add reasons of their own, such as `provider_usage_limit` for an exhausted ChatGPT plan allowance or `provider_no_endpoint_for_routing` when no OpenRouter provider meets the routing preferences; [their guide](analysis-providers.md) lists them.

A failed analysis is not a false positive: the finding stays open in the report and in every gate. A fatal error stops sending, so a stopped run costs at most one more request than the last successful one, plus its retries.

### Provider interface

A provider subclasses `crab_risk_scan.analysis.providers.Provider`. In-process providers are listed in `REGISTRY`; remote ones live in `crab_risk_scan.analysis.remote`, are listed in `REMOTE` and are imported only when a configuration names them.

| Member | Contract |
|---|---|
| `from_config(options, *, model, policy, environ, config_dir, untrusted)` | Validate the `options` of the configuration, resolve credentials from `environ` and refuse files inside `untrusted` (the checkout). `policy` is the loaded network policy, or None for `preview`. |
| `describe()` | `name`, `kind` (`remote`, `local` or `replay`), `origin`, `model` and `billing` (`none`, `metered`, `subscription` or `unknown`). It is shown by the preview and bound into the payload digest. |
| `settings()` | Request settings outside `describe()` that consent must cover, such as the key variable and the output token cap: JSON values, never a secret. The preview shows them as `provider_settings` and the digest includes them when present. Default: none. |
| `notes()` | Fixed lines on billing and data use that the preview and the run print. They are not part of the digest. |
| `advice(token)` | One fixed line of guidance for a `provider_<token>` failure, or None |
| `complete(request)` | Receive one `ProviderRequest` (system text, enveloped evidence, timeout, maximum answer size, and the finding's fingerprint as a local key that must not be sent) and return a `ProviderResult` (text, `incomplete`, optional `usage`), or raise `ProviderError(token, fatal)` |

Remote providers check every connection against the network policy for the `analysis` purpose. The `billing` field tells the operator, before consenting, whether a run may cost money.

## Limitations

- Callers come from a heuristic name search, not a call graph; missing callers or safeguards lead to `insufficient_context`.
- Redaction is pattern-based and not exhaustive. Model text may quote source, including values the redactor does not recognise.
- HEAD is read, not verified against the work tree, and only the flagged span is fingerprint-checked: uncommitted edits elsewhere in the checkout are not detected.
- The consent digest covers what is sent, not the recorded answers of the replay provider.
- There are no follow-up requests: a model cannot ask for more files in the same run.
- The server, the WebUI and the HTML and Word reports do not show analyses yet.
- Provider safety systems can refuse security content (`provider_blocked`); review those findings yourself.
