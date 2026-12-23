# DomainTwistex

DomainTwistex is a pure Elixir library for domain name permutation generation and typosquatting detection. It generates domain permutations, finds the registered ones with a fast two-stage DNS pipeline, and enriches each hit with DNS, HTTP/TLS, and WHOIS data. It returns raw data and leaves the judgment of what's malicious to an analyst or model.

## Features

- **26 permutation algorithms** - Addition, Bitsquatting, Hyphenation, HyphenationTldBoundary, Insertion, Omission, Repetition, Replacement, Subdomain, Transposition, VowelSwap, VowelShuffle, DoubleVowelInsertion, Keyword, Compound, SubdomainPrefix, TLD, FauxTLD, Mapped, Homoglyph (Latin + Cyrillic), Hosted, NumeralSwap, TokenReorder, NumericAffix, BrandTypoKeyword, and CollapsedSuffix
- **IDN-aware** - homoglyph permutations are punycode-encoded (`xn--`) so they actually resolve; the Unicode form is kept for display
- **Public-suffix aware** - `https://mail.example.co.uk/login` is analyzed as `example.co.uk`
- **Two-stage scanning** - one cheap A query per permutation at high concurrency, full enrichment only for registered names
- **Registered, not just resolving** - NOERROR vs NXDOMAIN detection finds MX-only and parked domains, not only ones with A records
- **Registry wildcard filtering** - discards hits that only resolve because their TLD answers for every name
- **DNS enrichment** - A/AAAA/CNAME/MX/TXT/DMARC/NS/wildcard with EDNS0, TCP fallback on truncation, retries, and custom resolvers
- **HTTP/TLS probing** - status, `Server`, `Location`, page title, and certificate issuer/SANs/age over HTTP and HTTPS
- **WHOIS/RDAP enrichment** - registrar, creation date, and domain `age_days` via RDAP-first, WHOIS-fallback (on by default)
- **Baseline comparison & posture signals** - enriches the original domain as a baseline and tags hits with `shares_nameservers`, `shares_ips`, `shares_mx`, `redirects_to_original`, `has_mx`, and `web_only`
- **Fuzzy matching scores** — Jaro, Levenshtein, character diff, keyboard proximity
- **SPF record parsing** — full RFC 7208 terms, lookup counting, warnings, and provider categorization
- **Partial results** — slow lookups never drop a domain; timed-out checks are reported per result
- **Streaming and distributed scanning** — `analyze_stream/2`, or split work across Erlang nodes
- **CLI task** — `mix twist` for command-line scanning

## Installation

Add `domaintwistex` to your list of dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:domaintwistex, "~> 1.6"}
  ]
end
```

### Prerequisites

- Elixir 1.17 or later
- OTP 27+ (for `String.jaro_distance/2`)

No Rust toolchain required — permutation generation is pure Elixir.

## Usage

### Domain Analysis

```elixir
# Full analysis — resolves original + all permutations
result = DomainTwistex.analyze("example.com")

# Returns:
%{
  domain: "example.com",
  original: %{fqdn: "example.com", resolvable: true, nameservers: [...], ...},
  permutations: [
    %{
      kind: "Homoglyph",
      fqdn: "xn--exmple-jta.com",
      unicode: "exàmple.com",
      registered: true,
      resolvable: true,
      mx_records: [%{priority: 10, server: "mail.xn--exmple-jta.com"}],
      server_response: %{http: %{...}, https: %{status_code: 200, title: "Sign in"}, tls: %{age_days: 3, ...}},
      whois: %{registrar: "...", creation_date: "2026-10-01T...", ...},
      timed_out: [],
      ...
    },
    ...
  ],
  stats: %{
    total: 3312, found: 42, resolvable: 37, mx: 12,
    wildcard_filtered: 5, dns_errors: 0, timeouts: 1, elapsed_ms: 9_876
  }
}

# With options
result = DomainTwistex.analyze("example.com",
  nameservers: ["1.1.1.1", "8.8.8.8"],
  dns_concurrency: 500,
  whois: false,
  kinds: [:homoglyph, :bitsquatting, :tld]
)
```

### Streaming

```elixir
"example.com"
|> DomainTwistex.analyze_stream()
|> Stream.filter(&(&1.mx_records != []))
|> Enum.each(&notify/1)
```

### MX-Only Filter

```elixir
# Returns only permutations with MX records (potential phishing)
result = DomainTwistex.analyze_mx("example.com")
```

### Permutation Generation (No Resolution)

```elixir
permutations = DomainTwistex.permutations("example.com")
# => [%{fqdn: "examplea.com", tld: "com", kind: "Addition"}, ...]

# Full TLD list + FauxTld
DomainTwistex.permutations("example.com", tlds: :all, faux_tld: true)

# Crypto governance pack + Hosted pages.dev + NumericAffix + brand alias
DomainTwistex.permutations("thegraph.com",
  keyword_packs: [:crypto],
  hosted: true,
  numeric_affix: true,
  keywords: [],
  aliases: ["graph"]
)

# Cloud/infra pack + per-brand product stacking
DomainTwistex.permutations("microsoft.com",
  keyword_packs: [:cloud],
  products: ["teams", "outlook", "azure", "iis"]
)

# Built-in wordlists, hosted defaults, and carrier apexes (for CT / passive DNS watchlists)
DomainTwistex.Permutate.keyword_packs()
DomainTwistex.Permutate.locale_keywords()
DomainTwistex.Permutate.lure_registrations()
DomainTwistex.Permutate.hosted_suffixes()
```

### Distributed Scanning

```elixir
Node.connect(:"node2@host")
result = DomainTwistex.analyze_distributed("example.com")
# Same shape as analyze/2; chunks from failed nodes are re-run locally
```

### CLI

```bash
mix twist example.com
mix twist -c 100 --no-whois example.com
mix twist -n 1.1.1.1 -n 8.8.8.8 --dns-concurrency 500 example.com
mix twist --format json -o results.json example.com
mix twist -k homoglyph,bitsquatting example.com
mix twist --keyword-packs crypto --hosted --numeric-affix --aliases graph thegraph.com
mix twist --keyword-packs cloud --products teams,outlook,azure microsoft.com
mix twist --keyword-packs travel --brand-typo-keywords hostelworld.com
mix twist --collapsed-suffix taxes.gov.il
mix twist --pseudo-tlds --locale false example.pl

# Refresh the bundled IANA WHOIS server map (priv/whois_servers.json)
mix update_whois_servers
```

## Options

| Option | Default | Description |
|--------|---------|-------------|
| `max_concurrency` | `max(System.schedulers_online() * 4, 16)` | Concurrent enrichments (stage 2) |
| `dns_concurrency` | `200` | Concurrent existence probes (stage 1) |
| `timeout` | `15000` | Enrichment budget per domain (ms) |
| `dns_timeout` | `5000` | Timeout per DNS query (ms) |
| `http_timeout` | `5000` | Timeout per HTTP/HTTPS request (ms) |
| `retries` | `1` | DNS retries on timeout/SERVFAIL |
| `nameservers` | Cloudflare, Google, Quad9 unfiltered | `nil` uses the system resolver. 40 in-flight probes per resolver |
| `whois` | `true` | WHOIS/RDAP lookups for registered hits (`false` is faster) |
| `ordered` | `false` | Return results in permutation order instead of grouped by kind |

### Permutation Options

| Option | Default | Description |
|--------|---------|-------------|
| `tlds` | `:common` | `:common` (curated, including `us.com`, `it.com`, `co.com`, `gr.com`, `us.org`), `:pseudo` (common plus the private-suffix class), `:all`, or a list |
| `kinds` | all | Only these kinds, e.g. `[:homoglyph, "Tld"]` |
| `faux_tld` | `false` | Include FauxTld permutations |
| `double_vowel` | `true` | Include DoubleVowelInsertion |
| `vowel_shuffle` | `false` | Include VowelShuffle (up to 625 entries) |
| `keywords` | `:default` | `:default` (full built-in list), `:priority`, or a custom list of strings |
| `priority_keywords_only` | `false` | Alias for `keywords: :priority` |
| `extra_keywords` | `[]` | Additional keyword strings appended to `keywords` |
| `keyword_packs` | `[]` | Opt-in vertical keyword packs (e.g. `[:crypto, :cloud, :travel, :dev]`) appended to `Keyword`, `Hosted`, `NumericAffix`, `BrandTypoKeyword`, and `CollapsedSuffix` |
| `products` | `[]` | Per-brand sub-product names (e.g. `["teams", "outlook", "azure"]`) stacked with `online`, `web`, `login`, `app`, and `<brand><product>helpdesk` under `Keyword` |
| `aliases` | `[]` | Brand tickers or short names (e.g. `["vrtx"]`, `["night"]`, `["graph"]`) run through `Keyword`, `Compound`, `SubdomainPrefix`, `Hosted`, `NumericAffix`, `BrandTypoKeyword`, and `CollapsedSuffix` |
| `keyword_tlds` | `:default` | `:default` (adds `.com` priority pass for non-`.com` targets), `[]`, or a list of TLDs |
| `keyword_tlds_scope` | `:active` | `:active` or `:priority` for explicit `keyword_tlds` |
| `compound` | `true` | Include two-sided `Compound` wrappers (`my{b}sso`, `on{b}zendesk`, etc.) |
| `subdomain_prefix` | `true` | Put the client label (and `aliases`) in front of known lure/carrier names (`{b}.getpasskey.com`, `{b}.mail-verify-center.com`, `{b}.{b}-okta.com`) |
| `locale` | `:auto` | `:auto` (from client suffix: `"pl"`, `"es"`, `"fr"`, `"it"`, `"de"`), an explicit pack code (e.g. `"pl"`), or `false` |
| `cyrillic` | `true` | Include Cyrillic single-character and whole-script homoglyphs |
| `hosted` | `false` | Include `Hosted` PaaS subdomain candidates (`connect-pages-{b}.pages.dev`, plus active `keyword_packs` labels) |
| `hosted_suffixes` | `["pages.dev", "vercel.app", "netlify.app"]` | PaaS suffixes used when `hosted` is enabled |
| `lure_roots` | `[]` | Extra `SubdomainPrefix` registrations (`"label.tld"` or `{label, tld}`) appended to `Permutate.lure_registrations/0` |
| `years` | `false` | Prefix priority keywords with this year and the next |
| `keyword_typos` | `false` | Join transposition, repetition, and omission of priority keywords onto the brand |
| `numeral_swap` | `false` | Swap a digit run at a label edge or hyphen with its Roman numeral |
| `spelled_numbers` | `false` | With `numeral_swap`, also use English number words (`6` / `six`) |
| `token_reorder` | `false` | Reorder a hyphenated label, or the tokens in `reorder_parts` |
| `reorder_parts` | `[]` | Closed-compound tokens, e.g. `["jersey", "mikes"]` |
| `typo_depth` | `1` | `2` adds a second omission, repetition, or replacement, capped at 48 names per kind |
| `numeric_affix` | `false` | Append or prepend 1–99 counters to hyphenated keyword+brand pairs across target domain, `aliases`, explicit `keyword_tlds`, and `hosted_suffixes` (when `hosted: true`); capped to priority keywords + active packs unless `keywords` is a list |
| `brand_typo_keywords` | `false` | Pair one-edit brand typos (plus brand plural) with hyphenated keywords for brands of 6+ characters; capped to priority keywords + active packs unless `keywords` is a list and bounded at 10,000 per target+TLD |
| `collapsed_suffix` | `false` | Collapse multi-part public suffixes (`gov.il` -> `govil`, `co.uk` -> `couk`) onto the brand and priority/`doc`/`document` keywords on `.com`, `.org`, and `.online` |

## Inspection Results

Each permutation result includes:

| Field | Type | Description |
|-------|------|-------------|
| `kind` | string | Permutation type (e.g., "Homoglyph", "Tld") |
| `fqdn` | string | ASCII domain name (punycode for IDNs) |
| `unicode` | string | Unicode form, only present for IDN permutations |
| `tld` | string | Public suffix |
| `registered` | boolean | Domain exists in DNS (NOERROR) |
| `resolvable` | boolean | Domain has A/AAAA records |
| `cname` | string or nil | CNAME target |
| `ip_addresses` | [string] | All resolved IPv4/IPv6 addresses |
| `public_ips` | [string] | Public addresses |
| `internal_ips` | [string] | Private/reserved addresses |
| `ip_flags` | [atom] | Flags like `:localhost`, `:private_10`, `:cgnat`, `:ipv6_ula` |
| `mx_records` | [map] | MX records sorted by priority |
| `txt_records` | [string] | TXT records |
| `spf_records` | map or nil | Parsed SPF (mechanisms, lookup count, providers, warnings); nil if none published |
| `dmarc` | map | DMARC policy |
| `nameservers` | [string] | Name servers |
| `wildcard` | boolean | Whether wildcard DNS is configured under the domain |
| `server_response` | map | `%{http: ..., https: ..., tls: ...}` (status, server, location, title, certificate), or `%{status: :skipped, reason: ...}` when no public IP is present or HTTP times out |
| `whois` | map or nil | WHOIS/RDAP data (`registrar`, `creation_date`, `age_days`, `expiration_date`, `registered`, `source`); nil if disabled or lookup failed |
| `signals` | map | Baseline/posture flags (`shares_nameservers`, `shares_ips`, `shares_mx`, `redirects_to_original`, `has_mx`, `web_only`) |
| `fuzzy` | map | Similarity scores (`jaro_winkler`, `levenshtein`, `levenshtein_normalized`, `char_diff`, `keyboard_proximity`, `tld_changed`) |
| `timed_out` | [atom] | Checks that didn't finish within the budget |

Results where `wildcard: true`, `public_ips: []`, and `mx_records: []` are filtered out, as are hits whose IPs match their TLD's registry wildcard.

## Permutation Types

| Kind | Description |
|------|-------------|
| Addition | Append a-z to domain |
| Bitsquatting | Flip one bit in each character |
| Hyphenation | Insert hyphens between characters. Labels of 3–4 characters also get the fully hyphenated form (`d-h-l`) |
| HyphenationTldBoundary | Hyphenate multi-part TLD boundary |
| Insertion | Insert adjacent keyboard characters |
| Omission | Remove each character |
| Repetition | Double each character |
| Replacement | Replace with adjacent keyboard characters |
| Subdomain | Insert dots to create subdomains |
| Transposition | Swap adjacent characters |
| VowelSwap | Replace vowels with other vowels |
| VowelShuffle | Combinatorial vowel replacement (opt-in) |
| DoubleVowelInsertion | Insert vowels between vowel pairs |
| Keyword | Prepend/append phishing, SSO, IT, recruiting, and legal keywords |
| Compound | Two-sided and multi-affix combosquat templates |
| SubdomainPrefix | Client label in front of a known lure registration |
| Tld | Replace TLD with common (or all) TLDs |
| FauxTld | TLD-like strings appended to the name (opt-in) |
| Mapped | Character substitutions (l->1, o->0, etc.) at each occurrence |
| Homoglyph | Latin and Cyrillic Unicode look-alike character substitution |
| Hosted | Brand subdomains on free-hosting / PaaS suffixes (opt-in) |
| NumeralSwap | Arabic, Roman, and spelled numerals at a label edge (opt-in) |
| TokenReorder | Reordered multi-word brand tokens (opt-in) |
| NumericAffix | 1–2 digit counters on hyphenated keyword+brand pairs (opt-in) |
| BrandTypoKeyword | One-edit brand typos paired with hyphenated keywords (opt-in) |
| CollapsedSuffix | Multi-part public suffix collapsed into label on common TLDs (opt-in) |

## Modules

- `DomainTwistex` — Public API
- `DomainTwistex.Twist` — Analysis pipeline
- `DomainTwistex.Permutate` — Permutation generator
- `DomainTwistex.Domain` — Normalization and public suffix parsing
- `DomainTwistex.IDNA` — Punycode encoding
- `DomainTwistex.DNS` — DNS resolution
- `DomainTwistex.HTTP` — HTTP/HTTPS and TLS certificate probing
- `DomainTwistex.Utils` — Enrichment, IP classification, fuzzy matching
- `DomainTwistex.SPF` — SPF record parser with provider categorization
- `DomainTwistex.SPF.ProviderCategories` — SPF provider category definitions
- `DomainTwistex.Whois` — RDAP/WHOIS domain lookups
- `DomainTwistex.ResolverError` — Raised when the configured resolvers don't answer at all
- `Mix.Tasks.Twist` — `mix twist` CLI scanner
- `Mix.Tasks.UpdateWhoisServers` — `mix update_whois_servers` IANA WHOIS map updater

## License

BSD-3-Clause

## Acknowledgments

Permutation algorithms inspired by [twistrs](https://github.com/haveibeensquatted/twistrs). This library was originally a Rust NIF wrapper around twistrs and has been rewritten as pure Elixir.
