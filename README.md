# Cyberjury

[![CI](https://github.com/eth4nr00t/cyberjury/actions/workflows/ci.yml/badge.svg)](https://github.com/eth4nr00t/cyberjury/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/cyberjury)](https://pypi.org/project/cyberjury/)
[![Python](https://img.shields.io/pypi/pyversions/cyberjury)](https://pypi.org/project/cyberjury/)
[![License](https://img.shields.io/pypi/l/cyberjury)](https://github.com/eth4nr00t/cyberjury/blob/main/LICENSE)
[![Downloads](https://static.pepy.tech/badge/cyberjury)](https://pepy.tech/projects/cyberjury)

AI-assisted security review of code and the attack surface it exposes.

- **Diff review** checks the changes in a Git range, with the repository as context, and anchors each finding to a changed line. It skips code outside the diff, so it cannot replace a repository review.
- **Repository review** checks every source file in the repository and anchors each finding to the line that needs fixing.

Structural code analysis covers C, C++, Go, Java, JavaScript, Python, Rust, Solidity, TypeScript, and TSX. Files in other languages are still reviewed from their raw source.

## Install

```bash
pip install cyberjury
```

## Configure

All settings come from a `.env` file in the working directory, and an exported shell value overrides the file. Copy [.env.example](https://github.com/eth4nr00t/cyberjury/blob/main/.env.example) to `.env` and fill in `CYBERJURY_API_KEY`, because the example sets every other setting to its default. When you change `CYBERJURY_PROVIDER`, also change `CYBERJURY_BASE_URL` and `CYBERJURY_MODEL`. Clear `CYBERJURY_STATE_DIR` to follow `XDG_DATA_HOME`.

| Setting | Meaning |
| :--- | :--- |
| `CYBERJURY_PROVIDER` | Model provider, `openai` or `anthropic`, default `openai`. |
| `CYBERJURY_API_KEY` | Provider API key, required. |
| `CYBERJURY_BASE_URL` | Provider endpoint, default `https://api.openai.com/v1` for OpenAI and `https://api.anthropic.com` for Anthropic. |
| `CYBERJURY_MODEL` | Model name, default `gpt-6.2-sol` for OpenAI and `claude-opus-5-5` for Anthropic. |
| `CYBERJURY_CONCURRENCY` | Number of model requests run in parallel, default `8`. |
| `CYBERJURY_STATE_DIR` | Review state directory, default `~/.local/share/cyberjury`, or `$XDG_DATA_HOME/cyberjury` when `XDG_DATA_HOME` is set. |

## Review

```bash
cyberjury review diff origin/main...HEAD /path/to/repo
cyberjury review repository /path/to/repo
```

A repository review of a Git work tree, or of a directory inside one, covers the tracked files and the untracked files Git does not ignore, but not the contents of Git submodules. A plain directory is covered completely. Running a repository review again resumes open work. Use `--fresh` to start a new review session.

## Surface review

```bash
cyberjury review surface scope.yaml --input subdomains.txt --input httpx.jsonl
```

A surface review checks the hosts your own discovery tools found for exposures an outside attacker could reach. It needs no model settings. Each `--input` file holds host, address, `host:port`, or URL lines, or subfinder or httpx JSON lines. The scope roots are reviewed too.

```yaml
roots: [example.com]
cidrs: [203.0.113.0/24]
exclude: [status.example.com]
resolvers: [1.1.1.1, 8.8.8.8]
probe: {enabled: true, rate_per_host: 2, max_concurrency: 4, user_agent: "cyberjury (security@example.com)"}
```

A host is in scope when it is a root or a subdomain of one and is not excluded, and an address when it lies in `cidrs`. Every DNS answer of an in-scope name must be a global address or lie in `cidrs`, or the name is refused. Names are looked up through `resolvers`, given as addresses with an optional port, or through the system resolver when there are none; set public resolvers to see the internet's answers from inside a network with its own DNS view. A name whose A or AAAA lookup gets no definitive answer is unresolved. The review sends only GET requests, connects only to the addresses it checked, and follows at most three redirects that keep the scheme, host, and port. It requests `/`, `/.git/HEAD`, `/.env`, `/robots.txt`, and `/sitemap.xml` on each in-scope HTTP endpoint, and the path of each input URL without its query. It then requests the paths the site itself names on the same scheme, host, and port: robots.txt rules up to their first wildcard, sitemap entries, and the links of its pages other than directory listings, two steps deep and at most 50 per endpoint, skipping static files such as images, scripts, and stylesheets. Set `enabled: false` to classify assets without sending any request.

The attempt directory holds `assets.json` with each asset's scope status and CNAME targets, `observations.json` with each response's status, headers, title, body hash, and what named its path, and `exposures.json` with each exposure, its severity, and its redacted evidence. Besides what the responses show, a name is an exposure when its DNS answer holds a non-public address outside `cidrs`, or when its CNAME target does not exist or has no address.

## Output

A review stores its results in `reviews/<review-id>` under `CYBERJURY_STATE_DIR`. The findings of each attempt are in `attempts/<attempt>/findings.json`, which groups findings that one code change fixes into `issues`.

When a review ends, it prints its records to stdout as `cyberjury.record/v1` JSON, with the attempt record last. Each record has a `status` of `ok`, `incomplete`, `failed`, or `interrupted`. A `failed` or `incomplete` record also has an `error` whose `code` is `config`, `input`, `busy`, `model`, or `internal`.

| Exit code | Meaning |
| :--- | :--- |
| `0` | The review finished `ok`. |
| `1` | The review ended `incomplete` or failed with a `busy` or `model` error. Running it again can finish it. |
| `2` | The review failed with a `config` or `input` error, or its arguments were invalid. Running it again works only after the cause is fixed. |
| `3` | The review failed with an `internal` error. Running it again does not fix it. |
| `130` | The review was `interrupted` by SIGINT, such as Ctrl+C. |
| `143` | The review was `interrupted` by SIGTERM. |
