# Changelog

## v1.6.0

### New

- Added CentralNic private suffixes `co.com` and `gr.com` to `priv/tlds.txt`, `@pseudo_tlds`, and `@common_tlds`, and promoted `us.org` into `@common_tlds` so `Domain.split/1`, `Tld`, and `FauxTld` handle them out of the box.
- Added opt-in `:travel` (`priv/keywords/travel.txt`: `arrival`, `booking`, `checkin`, `guest`, `guestdetails`, `guests`, `prearrival`, `precheckin`, `preconfirm`, `reserv`, `reservation`, `reservations`, `stay`, `stays`) and `:dev` (`priv/keywords/dev.txt`: `cli`, `desktop`, `labs`) keyword packs via `:keyword_packs`.
- Added opt-in `BrandTypoKeyword` (`brand_typo_keywords: true`, CLI `--brand-typo-keywords`) pairing priority-ordered one-edit brand typos (starting with `<brand>s`, then `Omission`, `Transposition`, `Repetition`, `Replacement`, `Insertion`, and `Addition`) with hyphenated keywords for brands of 6+ characters, scoped to priority keywords + active packs unless `:keywords` is explicit and capped at 10,000 entries per target+TLD.
- Added opt-in `CollapsedSuffix` (`collapsed_suffix: true`, CLI `--collapsed-suffix`) collapsing multi-part public suffixes (`gov.il` -> `govil`, `co.uk` -> `couk`) onto `<brand>-<collapsed>` and `<kw>-<brand>-<collapsed>` across `.com`, `.org`, and `.online` (plus explicit `:keyword_tlds`).
- Expanded default `Hosted` PaaS suffixes to `["pages.dev", "vercel.app", "netlify.app"]` and exposed `Permutate.hosted_suffixes/0`.
- Added leading `com-<brand>` / `com-<brand>1` (and target suffix prefix) forms, `com-gift-cards.com`, and 10 financial/vishing carrier apexes (`moible.online`, `depositsecure.site`, `refund.ac`, `mobiles.forum`, `securecase.us`, `caseportal.site`, `insuredgate.xyz`, `offical.info`, `offical.one`, `verify-notice.site`) to `SubdomainPrefix`.
- Added `{brand}helpdeskchat` and `onlinehelpdesk{brand}` to `Compound`, unhyphenated `{brand}{product}helpdesk` to `:products`, and hyphen-prefix-only `use-<brand>` to `Keyword`.

### Keywords

Added to `priv/keywords.txt`: `caseportal`, `confirms`, `depositsecure`, `document`, `documents`, `download`, `helper`, `infopage`, `infos`, `install`, `installer`, `insuredgate`, `passkeycare`, `securecase`, `secured`, and `webdetails`.

These stay out of the global defaults on purpose: bare `insured`, `case`, `moible`, `offical`, and `use` (hyphen-prefix only); `.date`, `.forum`, `.ac`, `.garden`, `.luxe`, and `.casa` in `@common_tlds` (already available via `tlds: :all`); unconfirmed bare-domain passkey/helpdesk leads from #27 (pass via `:lure_roots`); and non-finite random-suffix / brandless monitoring patterns.

### Fixed

- Hardened registry wildcard zone resolution in `Twist` so hits crossing into second-level public suffixes (such as `com.ph`, `net.ph`, and `org.ph`) always probe their second-level wildcard zone rather than truncating to apex `.ph`.

## v1.5.0

### New

- Added opt-in `:cloud` keyword pack (`priv/keywords/cloud.txt`: `cloudinfra`, `cloudplatform`, `cloudresources`, `compute`, `computeservices`, `hosting`, `infra`, `resources`, `serverinfra`, `servers`, `virtualcompute`, `virtualservers`, `vps`, `vpshosting`) via `:keyword_packs`.
- Added opt-in `:products` option (CLI `--products`) to emit hyphenated `<brand>-<product>` and bounded two-token stacks (`<brand>-<product>-<kw>`, `<brand>-<kw><product>`, `<brand>-<kw>-<product>`) over `online`, `web`, `login`, and `app` under `Keyword` (13 names per product per TLD).
- Added mail-verification carrier apexes (`mail-verify-center.com`, `verify-center.com`, `verifycenter.com`, `mailverify.com`) to `SubdomainPrefix` and exposed `Permutate.lure_registrations/0`.

### Fixed

- `mix twist --locale false` (or `none` / `off`) now disables auto locale detection instead of raising an unknown-locale error.
- Grouped `DomainTwistex.SPF.Providers.*` under `"SPF Providers"` in ExDoc so `Core` modules lead the sidebar, synced missing options and return fields across `README.md` and module docs, and enabled doctests for `DomainTwistex`, `Permutate`, `SPF`, and `Utils`.

## v1.4.0

### New

- Added opt-in vertical keyword packs (`:keyword_packs`, CLI `--keyword-packs`, introspection via `Permutate.keyword_packs/0`), starting with the `:crypto` pack (`priv/keywords/crypto.txt`: `datavote`, `governance`, `stake`, `staking`, `vote`, `votedata`, `votehub`, `votes`, `voting`). Packs stay out of the global keyword list so non-crypto runs stay clean, and feed `Keyword`, `Hosted` (`vote-{brand}.pages.dev`, `{brand}-vote.pages.dev`, `votedata-{brand}.pages.dev`, `{brand}-datavote.pages.dev`, etc.), and `NumericAffix`.
- Added opt-in `NumericAffix` (`numeric_affix: true`, CLI `--numeric-affix`) generating 1–99 counters around hyphenated keyword+brand pairs (`1-vote-gauntlet`, `votes-lighter1`, `graph-votehub33`, and hyphenated trailing counters). Capped to priority keywords plus active packs unless `:keywords` is an explicit list; covers `:aliases`, explicit `:keyword_tlds`, and `:hosted_suffixes` when `hosted: true`.

## v1.3.0

### New

- Added opt-in `NumeralSwap` (`numeral_swap: true`). A digit run of 1–20 at the start or end of a label, or next to a hyphen, is also emitted as a lowercase Roman numeral (`gta6.com` → `gtavi.com`), and a trailing Roman numeral is emitted as digits (`gtavi.com` → `gta6.com`). `spelled_numbers: true` adds the English words `one` through `ten`.
- Added opt-in `TokenReorder` (`token_reorder: true`). Hyphenated labels are reordered. `:reorder_parts` reorders a closed compound (`["jersey", "mikes"]` → `mikesjersey.com` and `mikes-jersey.com`). Two or three parts only.
- Added `:lure_roots` for extra `SubdomainPrefix` registrations (`"rsvpconnect-events.com"` or `{label, tld}`). Built-in lure roots now include `rsvpconnect-events.com`, `addmypasskey.com`, `passkeyadd.com`, `passkeydeploy.com`, and `mountmykey.com`. Thematic host labels `it.`, `helpdesk.`, and `sso.` are emitted on `.support` and `.help`.
- Added `:years` (default off). It prefixes the priority keywords, plus `christmas`, `xmas`, `bonus`, `giveaway`, and `rewards`, with the current UTC year and the next (`2027-christmas-brand`).
- Added `:keyword_typos` (default off). Transposition, repetition, and omission of each priority keyword of 4+ letters are joined to the brand.
- Added `:typo_depth` (`1` or `2`, default `1`). Depth 2 applies one more omission, repetition, or replacement to labels of 5–12 characters, and keeps at most 48 extra names per kind.
- Added `:pseudo` to `:tlds`. `tlds: :common` now includes `us.com`, `eu.com`, `eu.cc`, `uk.com`, `de.com`, and `it.com`. `tlds: :pseudo` also adds `cn.com`, `sa.com`, `za.com`, `br.com`, `ru.com`, `jpn.com`, `us.org`, `gb.net`, and `com.de`.
- Locale packs: `es` (`encuesta`), `fr` (`questionnaire`), `it` (`gruppo`), and `de` (`schuhe`). `pl` gains `buty`.
- `Keyword` now repeats the brand's last letter at a glued suffix (`asics` + `outlet` → `asicssoutlet`) and, when the keyword is also a curated TLD, emits `<brand><keyword>.<keyword>`. `ai` and `ia` are hyphen-only. `bf` is a hyphenated suffix only. `pl` and `de` are bare or hyphenated suffixes.
- `Compound` templates now include `workfor{brand}`, `work-for-{brand}`, and `auth-{brand}careers`.

### Keywords

Added to `priv/keywords.txt`: `billpay`, `bonus`, `boost`, `chat`, `christmas`, `club`, `customerchat`, `customerhelp`, `deploy`, `deployment`, `dialpad`, `e-card`, `ecard`, `event`, `events`, `getsupport`, `giveaway`, `globalsupport`, `greeting`, `invitation`, `invitations`, `paperless`, `play`, `reactivate`, `rewards`, `rollout`, `rsvp`, `sale`, `shoes`, `signinwith`, `street`, `style`, `toll`, `tolls`, `winter`, and `xmas`.

These stay out of the global list, on purpose: `meeting`, `parking`, `mount`, `party`, `wave`, `flex`, `forge`, `mart`, `booster`, `macos`, `macbook`, `sandwich`, `rspv` (use `:keyword_typos` on `rsvp`), and a second typo edit on by default. `.vu` was already in the TLD list. Registrar and cheap-TLD weighting stays with the caller.

## v1.2.0

### New

- Added `SubdomainPrefix` (on by default, `subdomain_prefix: false` to skip). For one client domain it emits the finite lure names that put that client's label on the left: `{brand}.getpasskey.com`, `{brand}.passkeyhelpdesk.com`, `{brand}.setupsso.com`, double-brand names such as `{brand}.{brand}-okta.com` and `{brand}.passkey-{brand}.com`, and dot-confusion names such as `{brand}.com-mfa.icu` and `{brand}.com.getpasskey.org`. Aliases are included. Digit padding (`pl-44783`) and `<brand>-[a-z]{2,3}` suffixes are not generated.
- Added `:locale`. `:auto` loads `priv/keywords/pl.txt` when the client's public suffix country code is `pl`. `"pl"` forces that pack. `false` skips it. The pack feeds `Keyword` on a built-in keyword run and `SubdomainPrefix` on the cheap-TLD label watch (`{brand}.oferta.sbs`, `{brand}.e-zamowienia.sbs`). It is not merged into the global keyword list.
- `Hyphenation` now also emits the fully hyphenated label for 3- and 4-character client names (`dhl.com` → `d-h-l.com`).
- Added `guide` to the curated TLD list.

### Keywords

Added to `priv/keywords.txt`: `cancel`, `commercial`, `cybermonday`, `disable`, `express`, `help-desk`, `live-chat`, `live-support`, `livechat`, `livesupport`, `ms365`, `mytrack`, `outage`, `primary`, `primaryset`, `rollback`, `singlesday`, and `terminate`. `disable`, `cancel`, `authorize`, `commercial`, `treasury`, `cybermonday`, and `ms365` are on the priority list. Bare `get`, `try`, `only`, and `link` stay off the global list and are only used inside the curated lure names above.

## v1.1.0

### New

- Added `Compound` permutation kind (on by default via `:compound`) for two-sided `my{brand}{kw}` wrappers and SaaS/recruiting combosquat templates (`on{brand}zendesk`, `{brand}-my-salesforce`, `oktalogin-{brand}`, `lifeat{brand}careers`, etc.).
- Added opt-in `Hosted` permutation kind (`hosted: true`, `:hosted_suffixes`, defaulting to `["pages.dev"]`) for free-hosting / PaaS brand redirector candidates (`connect-pages-{brand}.pages.dev`, `{brand}.pages.dev`, `{brand}-{kw}.pages.dev`).
- Added Cyrillic single-character and capped whole-script IDN homoglyphs (including `U+04CF` palochka and `U+04E9` barred o, controlled by `cyrillic: true`) plus Latin hook look-alikes (`U+0199` and `U+01AD`).
- Added runtime customization options `:keywords`, `:extra_keywords`, `:aliases` (runs short tickers/abbreviations through `Keyword`, `Compound`, and `Hosted` without short-label typo noise), `:keyword_tlds`, and `:keyword_tlds_scope`, plus introspection helpers `Permutate.keywords/0` and `Permutate.priority_keywords/0`.
- Non-`.com` target domains now automatically check `@priority_keywords` against `.com` as well when `:keyword_tlds` is `:default`.
- Added `age_days` to RDAP and WHOIS lookup results (`Whois.parse_age_days/1`).
- Added `:signals` map (`shares_nameservers`, `shares_ips`, `shares_mx`, `redirects_to_original`, `has_mx`, `web_only`) to enriched permutation results and `mix twist` CSV output.
- Added matching CLI flags to `mix twist`: `--extra-keywords`, `--keywords-file`, `--aliases`, `--keyword-tlds`, `--keyword-tlds-priority`, `--no-compound`, `--no-cyrillic`, `--hosted`, and `--hosted-suffixes`.

### Accuracy

- Repaired `si`--`z` truncation in `priv/keywords.txt` and expanded the built-in corpus to 868 sorted keywords covering recruiting/HR lures (`hire`, `hires`, `hiring`, `careers`, `jobs`, `interviews`, `webinar`, `paidexpert`, `lifeat`, etc.), ShinyHunters/Com SSO & IT lures (`sso`, `okta`, `internal`, `ticket`, `passkey`, `salesforce`, `zendesk`, `report`, etc.), and legal pretexts (`legal`, `legaldept`, `dept`, `counsel`, `litigation`, `settlement`, `subpoena`).
- Ensured `@keywords` is always a superset of `@priority_keywords` on default runs.
- Added `career`, `careers`, `jobs`, `claims`, `report`, `legal`, `law`, and `attorney` to `@common_tlds`.
- Retained MX-active hits in `Twist` even when `wildcard: true` and `public_ips: []`.

## v1.0.0

First stable release! The library has been extensively refactored and is now production-ready.

All features from v0.10.0 are included with improved stability and documentation.

## v0.10.0

### Breaking changes

- Modules reorganized under `DomainTwistex.*` (`DomainTwistex.Twist`, `DomainTwistex.DNS`, `DomainTwistex.Whois`, ...); `DomainTwistex` is the public entry point.
- The original domain is no longer included in permutations.
- Homoglyph and other IDN permutations now have an ASCII (punycode) `:fqdn` and a `:unicode` key.
- `server_response` is now `%{http: ..., https: ..., tls: ...}` with integer status codes.
- SPF mechanisms are maps (`%{type:, qualifier:, value:}`) instead of tuples; `all_mechanism` is `nil` when absent.
- `analyze_distributed/2` returns the same map shape as `analyze/2`.
- `vowel_shuffle` is now off by default and capped at 4 vowels; `Tld` permutations use a curated ~150 TLD list by default (`tlds: :all` for the previous behavior).
- Unknown options raise `ArgumentError`.
- WHOIS/RDAP is now on by default (`whois: false` or CLI `--no-whois` to skip). It only runs for registered hits.
- Results are sorted by kind, then name (`ordered: true` keeps permutation order).
- `spf_records` is `nil` when no SPF record is published (was `{:error, reason}`), so results are JSON-encodable as-is.
- Removed: `Utils.generate_permutations/2` (use `DomainTwistex.permutations/2`), `Utils.validate_domain_resolution/2` and `DNS.resolve_ips/2` (use `DNS.probe/2`), `Utils.check_server/2` (use `Utils.check_domain/3` or `HTTP.probe/3`), `Domain.suffixes/0`, `SPF.ProviderCategories.all_providers/0` and `known_domains/0` (use `SPF.list_categories/0`), and the CLI's `-w` alias.

### Accuracy

- IDN permutations are punycode-encoded before DNS/RDAP lookups, so homoglyph domains can actually be found.
- Domains are detected by NOERROR vs NXDOMAIN, so MX-only and parked domains are no longer missed.
- Probe timeouts are retried once and counted in `stats`. A saturated resolver no longer looks like "nothing is registered".
- Default resolvers are Cloudflare, Google, and Quad9 unfiltered, with at most 40 probes in flight per resolver. `nameservers: nil` (CLI `--system-dns`) keeps the system resolver. This default also applies when calling `DomainTwistex.DNS` functions directly.
- Input is normalized (case, URL scheme/path/port, trailing dot) and reduced to its registrable domain via the public suffix list.
- Registry wildcard TLDs are detected and their false positives filtered.
- IP classification covers all of 127/8, 0/8, 169.254/16, 100.64/10, documentation ranges, and IPv6.
- `Mapped` permutations apply at every occurrence; single-character labels no longer crash.
- WHOIS: exact field matching, line-anchored "not registered" detection, RDAP 404 treated as authoritative.
- SPF: qualifiers, `redirect=`, `exists`, `ptr`, bare `a`/`mx`, case-insensitivity, lookup limit and multiple-record warnings.
- Fuzzy scores compare the full name left of the public suffix; adds `tld_changed`.

### Performance

- Two-stage pipeline: one A query per permutation at `dns_concurrency` (default 200), full enrichment only for hits.
- CNAME is read from the A answer instead of a separate query.
- TCP fallback only on truncation or UDP timeout (previously also on NXDOMAIN).
- `:nameservers` option spreads queries across resolvers.
- RDAP bootstrap is fetched once (serialized), indexed by TLD, and failures are cached.
- Defaults are computed at runtime instead of compile time.

### Resilience

- Enrichment runs under a per-domain budget; slow checks produce partial results listed in `:timed_out` instead of dropping the domain.
- `stats` now reports `found`, `resolvable`, `mx`, `wildcard_filtered`, `dns_errors`, and `timeouts`.
- Distributed chunks from failed nodes are re-run locally.
- WHOIS and HTTP responses are size-capped.

### New

- `DomainTwistex.analyze_stream/2` for streaming results.
- The original domain is enriched as a baseline (`:original`) for comparing nameservers, IPs, and MX.
- HTTPS probing with page title, `Location`, and TLS certificate issuer/SANs/age.
- `:kinds`, `:tlds`, `:nameservers`, `:dns_concurrency`, `:dns_timeout`, `:http_timeout`, `:retries` options.
- `mix twist`: `--nameserver`, `--dns-concurrency`, `--dns-timeout`, `--kinds`, `--all-tlds`, `--faux-tld`, `--vowel-shuffle`, `--no-whois`; `--priority-keywords` now works; CSV is properly escaped and includes HTTP/TLS/WHOIS columns.
