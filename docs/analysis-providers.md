# Report Analysis through a LiteLLM gateway, OpenRouter or a ChatGPT plan

These providers plug into [Report Analysis](analysis.md) like the OpenAI, Anthropic and Gemini providers: write a
provider configuration outside the checkout, review the payload with `analysis preview`, and send it with
`analysis run --consent`. Nothing here runs during `scan`, `ci`, `gate` or `report`. Before the first finding is
sent, each provider checks its credential, so a rejected key, a spent budget or a missing sign-in stops the run with
nothing submitted. When an analysis fails, the original finding, its severity and the report stay unchanged.

| Provider | `provider` | Findings and excerpts go to | Credential | `billing` |
|---|---|---|---|---|
| LiteLLM gateway | `litellm` | Your gateway (`base_url` option), which forwards to its configured deployments | LiteLLM virtual key in `LITELLM_API_KEY` | `unknown`: your gateway's upstream providers bill under its configuration; the virtual key's budget applies |
| OpenRouter | `openrouter` | `https://openrouter.ai`, which forwards to an upstream provider chosen under your routing preferences | `OPENROUTER_API_KEY` | `metered`: prepaid OpenRouter credits, per token at the serving provider's price |
| ChatGPT plan | `chatgpt` | `https://api.openai.com` (`https://auth.openai.com` receives only sign-in and token renewal) | Sign in with ChatGPT, no API key | `subscription`: your ChatGPT plan or its credits; never metered API billing |

The `api_key_env` option reads the LiteLLM or OpenRouter key from another variable, and `max_output_tokens` sets their
output cap per finding (default 16384), as for the other remote providers. Keys never appear in configurations,
previews, analysis documents or diagnostics. The preview and the run print each provider's notes on routing, billing
and data use before anything is sent. The consent digest also covers the gateway URL, the routing preferences and the
ChatGPT account, so a run refuses a consent given for other values. As for every provider, it covers the name of the
key variable but not the key: another LiteLLM or OpenRouter key in the same variable keeps the consent and is billed.

Only refusals that come before any generation are sent again: rate limits and overloads, twice at most, within 60
seconds. A timeout or a server error after the request was accepted fails that finding without a second request,
because the first one may already be billed. So does a rate limit or an overload that an accepted answer reports: an
error inside an HTTP 200 answer, or inside the ChatGPT event stream.

## LiteLLM gateway

CRAB talks only to the gateway: it has no upstream URL or upstream key of its own and sends the model alias as given.
A self-hosted example is [examples/litellm/config.yaml](../examples/litellm/config.yaml): it maps the alias
`crab-analysis` to an upstream model and requires the master key or a virtual key.

1. Start the gateway with the example configuration (see the comments in the file; virtual keys need its database).
2. Create a virtual key that can use only the alias, with a budget and an expiry. The master key goes to `curl` on
   standard input (`printf` is a shell builtin), so it does not appear in the process list:

   ```sh
   printf 'Authorization: Bearer %s\n' "$LITELLM_MASTER_KEY" |
     curl -sS https://litellm.internal.example/key/generate -H @- -H "Content-Type: application/json" \
       -d '{"models": ["crab-analysis"], "max_budget": 10, "duration": "30d"}'
   ```
3. Write the provider configuration outside the checkout, put the returned key in `LITELLM_API_KEY`, then preview and
   run as in [Report Analysis](analysis.md):

   ```json
   {"version": 1, "provider": "litellm", "model": "crab-analysis",
    "options": {"base_url": "https://litellm.internal.example"}}
   ```

`base_url` is `https` or, for a gateway on the same computer, plain `http` to a numeric loopback address such as
`http://127.0.0.1:4000` (not `localhost`). It may carry a path prefix (`https://gateway.example/litellm`) but no
credentials, query or fragment. CRAB posts findings to `<base_url>/chat/completions` and checks the virtual key with
`GET <base_url>/models` first. Redirects are never followed, and plain http never uses a proxy. The gateway's own
routing and fallbacks happen behind the alias, where CRAB cannot see or restrict them.

| Gateway answer | Reason | Effect |
|---|---|---|
| 401 unknown or invalid virtual key | `provider_authentication` | The run stops |
| 401 expired virtual key | `provider_expired_key` | The run stops |
| 401 or 403 naming an upstream exception | `provider_upstream_authentication`, `provider_upstream_permission` | The run stops: fix the deployment in the gateway |
| 400 `Invalid model name`, 404 with an error body | `provider_unknown_alias` | The run stops |
| 403 or 401: the key, team or user may not use the alias | `provider_alias_not_allowed`, `provider_permission` | The run stops |
| 404 without an error body, or a redirect | `provider_wrong_base_url` | The run stops |
| 422 or 429 budget exceeded | `provider_quota_exhausted` | The run stops |
| 429 gateway or upstream rate limit, deployments cooling down | `provider_rate_limited` | Retried after `Retry-After`, then the run stops |
| 503 or 529, no healthy deployments | `provider_unavailable` | Retried, then the run stops |
| 408 upstream timeout | `provider_timeout` | That finding fails; not sent again |
| 500, 502, 504 | `provider_server_error` | That finding fails; not sent again |
| Context window exceeded, content policy | `provider_request_too_large`, `provider_blocked` | That finding fails |
| An answer that contains the virtual key | `provider_credential_echo` | That finding fails; nothing of the answer is recorded |

Network policy entry: `{"origin": "https://litellm.internal.example", "purposes": ["analysis"]}`.

## OpenRouter

```json
{"version": 1, "provider": "openrouter", "model": "anthropic/claude-sonnet-4.5",
 "options": {"only": ["anthropic"], "allow_fallbacks": false}}
```

CRAB sends your routing preferences with every request as OpenRouter's `provider` object and never sends model
fallbacks (`models`):

| Option | Meaning | CRAB default |
|---|---|---|
| `only` (list of provider slugs) | Only these providers may receive the requests | not set |
| `order` (list) | Providers to try first; a preference, not a restriction | not set |
| `ignore` (list) | Providers that must not receive the requests | not set |
| `allow_fallbacks` (`true` or `false`) | `false`: no other public provider is tried. With `order`, private endpoints your organization can use stay eligible; without it, only the top-ranked provider serves the request. Use `only` to restrict who receives the requests. | not set (OpenRouter: `true`) |
| `data_collection` (`"allow"` or `"deny"`) | `deny` excludes providers that may store or train on requests | `"deny"` |
| `zdr` (`true` or `false`) | Zero-data-retention endpoints only; account settings may still admit Safety Retention endpoints | `false` |
| `max_price` (`{"prompt": N, "completion": N, "request": N}`) | Highest unit prices in USD per million tokens (request: per request); no request runs above them | not set |
| `require_parameters` (`true` or `false`) | Only providers that support every parameter, including the answer schema | `true` |

Provider slugs are lower case, for example `anthropic` or `google-vertex`, each listed once. The preview names
`https://openrouter.ai` as the destination, prints the effective preferences with their meaning, and states that each
request is charged in prepaid credits at the price of the provider that serves it. Before the first finding, CRAB asks
OpenRouter about the key (`GET /api/v1/key`, no evidence): an invalid key, a spent key credit limit or a spent budget
stops the run. A key without its own limit says nothing about the account balance; running out of credits then shows
up on the first request.

| OpenRouter answer | Reason | Effect |
|---|---|---|
| 401 | `provider_authentication` | The run stops |
| 402 insufficient credits, key credit limit; 403 guardrail, workspace or key budget | `provider_quota_exhausted` | The run stops |
| 402 in-flight budget, 429 rate limit | `provider_rate_limited` | Retried after `Retry-After`, then the run stops |
| 402 request too expensive for the remaining budget | `provider_request_too_large` | That finding fails |
| 404 unknown model | `provider_model_not_found` | The run stops |
| 404 "No endpoints found", 503 no provider meets the routing preferences | `provider_no_endpoint_for_routing` | The run stops: relax the preferences or choose another model |
| 503 provider overloaded, or a 503 from something in front of OpenRouter | `provider_unavailable` | Retried, then the run stops |
| 408 or 504 timeout | `provider_timeout` | That finding fails; not sent again |
| 502 provider error, other 5xx | `provider_server_error` | That finding fails; not sent again |
| 403 moderation or refusal | `provider_blocked` | That finding fails |
| An error inside a 200 answer | Classified like the error it carries; partial output is discarded | |

Network policy entry: `{"origin": "https://openrouter.ai", "purposes": ["analysis"]}`.

## ChatGPT plan (Sign in with ChatGPT)

OpenAI lets open-source, locally run apps use a signed-in user's ChatGPT plan for eligible Responses API requests
([Sign in with ChatGPT for open-source apps](https://developers.openai.com/siwc/token-sharing-open-source)). CRAB is
open source and `analysis run` runs on your computer; the CRAB server, WebUI and worker do not offer analysis. OpenAI
names ChatGPT Plus and Pro as eligible plans. CRAB enables the provider only when your sign-in grants ChatGPT plan
usage (`chatgpt.tokens.use.direct`) and the model is in your account's own model list.

```sh
crab-risk-scan analysis chatgpt sign-in                # opens the system browser
crab-risk-scan analysis chatgpt status --models        # accounts, plan usage, available models
crab-risk-scan analysis chatgpt sign-out
```

```json
{"version": 1, "provider": "chatgpt", "model": "gpt-6.2-sol", "options": {}}
```

The only option is `account`, a saved account as `status` shows it; without it the active account is used. The
preview and the run each resolve the account, print it, and bind it into the consent. `api_key_env` and
`max_output_tokens` are refused: the plan takes no API key, and OpenAI's preview limits for plan usage accept no
output cap.

| Command | Effect |
|---|---|
| `analysis chatgpt sign-in` | Registers CRAB for your ChatGPT account on the first sign-in, or renews the active account. CRAB listens on `http://127.0.0.1:1455` (another port when 1455 is busy) only during the sign-in, and opens the browser at a local address that forwards to OpenAI, so the sign-in request never appears in a process listing. Linux shows every program's command line to all users, so there CRAB also refuses connections from other users' programs; it needs a readable `/proc/net/tcp` for that and refuses to sign in without one. A returning sign-in shows OpenAI's account selection. The first sign-in with plan usage shows "You're using your ChatGPT plan". |
| `sign-in --add-account` | Registers another ChatGPT account or workspace; `--account ACCOUNT` signs in again to a saved one. A registration whose sign-in did not complete is listed by `status`; continue it with the `--account` command that `status` shows. |
| `sign-in --reconsent` | Asks for consent again, for example to enable plan usage after declining it |
| `analysis chatgpt status [--models]` | Saved accounts, the active one, plan usage, token expiry, granted scopes; `--models` lists the account's models |
| `analysis chatgpt sign-out [--account ACCOUNT]` | Revokes the renewable session with OpenAI and removes the tokens from this computer. When OpenAI does not confirm the revocation, disconnect CRAB in ChatGPT Settings. The registration is kept for a later sign-in. |

Each finding is one `POST https://api.openai.com/v1/responses` with `store: false` and `stream: true`, as OpenAI's
preview limits require. Only a completed response counts as an answer. The preview prints that the run uses your
ChatGPT plan and links to [ChatGPT usage settings](https://chatgpt.com/settings/usage). ChatGPT Plus has a five-hour
usage limit shared by every app that uses the plan.

| Situation | Reason | Effect |
|---|---|---|
| Not signed in, or plan usage not granted | | The preview refuses: sign in, or sign in with `--reconsent` |
| Model not in the account's model list | `provider_model_not_in_plan_catalog` | The run stops before any finding is sent |
| Usage limit reached (`subscription_sharing_usage_limit_exceeded`) | `provider_usage_limit` | The run stops. Review your plan or CRAB's limit in ChatGPT usage settings. CRAB never switches to an API key or another billing path; to use metered API billing, configure the `openai` provider. |
| Account or workspace not eligible, scope or route not authorized, capability not supported, admission refused | `provider_not_eligible`, `provider_scope_not_authorized`, `provider_route_not_supported`, `provider_unsupported_capability`, `provider_admission_refused` | The run stops |
| Session expired, revoked or disconnected in ChatGPT Settings | `provider_session_expired`, `provider_session_rejected`, `provider_refresh_rejected` | The run stops; the tokens of an expired session are removed; sign in again |
| Another account signed in since the preview | `provider_account_changed` | The run stops |
| Rate limit, usage or account information temporarily unavailable | `provider_rate_limited`, `provider_unavailable` | Retried, then the run stops |
| A server error after the request was accepted, an overload reported inside an accepted answer, or a stream that ends early | `provider_server_error`, `provider_stream_interrupted` | That finding fails; not sent again |
| Token renewal failed without a clear answer (timeout, connection loss, server error, unusable new tokens) | `provider_timeout`, `provider_connection`, `provider_server_error`, `provider_invalid_response` | The run stops: OpenAI may already have rotated the renewal token, which is never sent twice |

Tokens renew automatically about five minutes before they expire; renewal is serialized across CRAB processes.
Credentials stay out of reports, analysis documents, previews and messages: `status` shows only the scopes CRAB
requested and leaves out any model entry that contains a token of the session. They are kept per computer and per
user, never in a checkout. The `chatgpt` provider refuses a store inside the checkout under analysis, and on Windows a
store on a network path:

| System | Location | Protection |
|---|---|---|
| Windows | `%LOCALAPPDATA%\crab-risk-scan\chatgpt` | Tokens encrypted for your Windows account (DPAPI); links and junctions are refused |
| macOS | `~/Library/Application Support/crab-risk-scan/chatgpt` | Folders 700 and files 600, owned by you; CRAB refuses anything looser or linked, and any folder or link on the way to it that another user can change (as OpenSSH does for `~/.ssh`) |
| Linux | `${XDG_CONFIG_HOME:-~/.config}/crab-risk-scan/chatgpt` | As on macOS; sticky folders such as `/tmp` are accepted, group-writable ones are not (CRAB creates missing folders with mode 700) |

The folder holds one record per registration (`accounts/`), the active account (`active`) and this computer's host id
(`host-id`), which identifies the computer to OpenAI and is created once. The sign-in needs a browser on the same
computer. For a headless Linux host, follow OpenAI's
[self-hosted VM guide](https://developers.openai.com/siwc/token-sharing-open-source/self-hosted-vms): sign in on a
Linux or macOS computer, then copy the account file and `active` (not `host-id`) to the same folder on the host over
a secure channel, with modes 700 and 600; tokens saved on Windows cannot be copied.

CRAB calls the Responses API directly instead of running Codex app-server, which OpenAI describes for apps that
already use it: the same preview limits apply, and CRAB needs neither another executable nor an agent runtime with
shell tools next to the untrusted repository content it analyzes.

Network policy entries: `{"origin": "https://api.openai.com", "purposes": ["analysis"]}` and
`{"origin": "https://auth.openai.com", "purposes": ["analysis"]}` (sign-in, renewal, sign-out). The browser sign-in
itself happens outside CRAB.
