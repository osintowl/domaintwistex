defmodule DomainTwistex.Permutate do
  @moduledoc """
  Pure Elixir domain permutation generator.

  Generates domain permutations using 26 different algorithms to detect
  potential typosquatting, combosquatting, homograph attacks, and other
  domain abuse patterns.

  Input is normalized (lowercased, URL parts stripped) and reduced to its
  registrable domain using the public suffix list, so `https://mail.example.co.uk/`
  is permuted as `example.co.uk`. The original domain is never included in
  the output.

  Every permutation's `:fqdn` is in ASCII form and safe to resolve. Permutations
  containing Unicode (e.g. homoglyphs) are punycode-encoded and also carry a
  `:unicode` key with the human-readable form.

  ## Permutation Types

    * Addition - Appending a-z to domain
    * Bitsquatting - Single bit flips in characters
    * Homoglyph - Visually similar Latin and Cyrillic Unicode characters
    * Hyphenation - Adding hyphens between characters
    * HyphenationTldBoundary - Hyphen at TLD boundary
    * Insertion - Keyboard-adjacent character insertions
    * Omission - Removing single characters
    * Repetition - Repeating characters
    * Replacement - Keyboard-adjacent character replacements
    * Subdomain - Adding dots to create subdomains
    * Transposition - Swapping adjacent characters
    * VowelSwap - Replacing vowels with other vowels
    * VowelShuffle - All vowel combinations (optional, limited)
    * DoubleVowelInsertion - Insert vowel between adjacent vowels
    * Keyword - Common phishing, recruiting, SSO, IT, and legal keywords
    * Compound - Two-sided and multi-affix combosquat templates
    * SubdomainPrefix - Client label in front of a known lure registration
    * Tld - Different TLD variations
    * FauxTld - Fake TLD patterns (optional)
    * Mapped - Character to look-alike mappings (l->1, o->0)
    * Hosted - Brand subdomains on free-hosting / PaaS suffixes (optional)
    * NumeralSwap - Arabic, Roman, and spelled numerals (optional)
    * TokenReorder - Reordered multi-word brand tokens (optional)
    * NumericAffix - 1-2 digit counters on keyword+brand combos (optional)
    * BrandTypoKeyword - One-edit brand typos paired with hyphenated keywords (optional)
    * CollapsedSuffix - Multi-part public suffix collapsed into label (optional)

  """

  alias DomainTwistex.{Domain, IDNA}

  @vowels_lower ~c"aeiou"
  @vowel_shuffle_ceiling 4
  @cyrillic_whole_script_ceiling 32
  @ascii_lower ~c"abcdefghijklmnopqrstuvwxyz"

  @kinds ~w(Addition Bitsquatting Homoglyph Hyphenation HyphenationTldBoundary Insertion
            Omission Repetition Replacement Subdomain Transposition VowelSwap VowelShuffle
            DoubleVowelInsertion Keyword Compound SubdomainPrefix Tld FauxTld Mapped Hosted
            NumeralSwap TokenReorder NumericAffix BrandTypoKeyword CollapsedSuffix)

  @homoglyphs %{
    ?a => ~c"àáâãäåɑạǎăȧą",
    ?b => ~c"dʙɓḃḅḇƅ",
    ?c => ~c"eƈċćçčĉo",
    ?d => ~c"bɗđďɖḑḋḍḏḓ",
    ?e => ~c"céèêëēĕěėẹęȩɇḛ",
    ?f => ~c"ƒḟ",
    ?g => ~c"qɢɡġğǵģĝǧǥ",
    ?h => ~c"ĥȟħɦḧḩⱨḣḥḫẖ",
    ?i => ~c"1líìïıɩǐĭỉịɨȋī",
    ?j => ~c"ʝɉ",
    ?k => ~c"ḳḵⱪķƙ",
    ?l => ~c"1iɫł",
    ?m => ~c"nṁṃᴍɱḿ",
    ?n => ~c"mrńṅṇṉñņǹňꞑ",
    ?o => ~c"0ȯọỏơóö",
    ?p => ~c"ƿƥṕṗ",
    ?q => ~c"gʠ",
    ?r => ~c"ʀɼɽŕŗřɍɾȓȑṙṛṟ",
    ?s => ~c"ʂśṣṡșŝš",
    ?t => ~c"ţŧṫṭțƫƭ",
    ?u => ~c"ᴜǔŭüʉùúûũūųưůűȕȗụ",
    ?v => ~c"ṿⱱᶌṽⱴ",
    ?w => ~c"ŵẁẃẅⱳẇẉẘ",
    ?y => ~c"ʏýÿŷƴȳɏỿẏỵ",
    ?z => ~c"ʐżźᴢƶẓẕⱬ"
  }

  # Strictly Cyrillic code points (U+0400..U+052F), including U+04CF (palochka)
  # and U+04E9 (barred o) for whole-script and single-character IDN confusables.
  @cyrillic_homoglyphs %{
    ?a => ~c"а",
    ?b => ~c"в",
    ?c => ~c"с",
    ?d => ~c"ԁ",
    ?e => ~c"еєө",
    ?h => ~c"һн",
    ?i => ~c"іӏ",
    ?j => ~c"ј",
    ?k => ~c"кќ",
    ?l => ~c"ӏ",
    ?m => ~c"м",
    ?o => ~c"оө",
    ?p => ~c"р",
    ?q => ~c"ԛ",
    ?s => ~c"ѕ",
    ?t => ~c"т",
    ?v => ~c"ѵ",
    ?w => ~c"ԝ",
    ?x => ~c"х",
    ?y => ~c"уү"
  }

  @mapped %{
    "a" => ["4"],
    "b" => ["8", "6"],
    "d" => ["cl"],
    "e" => ["3"],
    "f" => ["ph"],
    "g" => ["9", "6"],
    "i" => ["1", "l"],
    "l" => ["1", "i"],
    "m" => ["rn", "nn"],
    "o" => ["0"],
    "q" => ["9"],
    "s" => ["5", "z"],
    "t" => ["7"],
    "u" => ["v"],
    "v" => ["u"],
    "w" => ["vv"],
    "z" => ["2", "s"],
    "0" => ["o"],
    "1" => ["i", "l"],
    "2" => ["z"],
    "3" => ["e"],
    "4" => ["a"],
    "5" => ["s"],
    "6" => ["b", "g"],
    "7" => ["t"],
    "8" => ["b"],
    "9" => ["g", "q"],
    "ck" => ["kk"],
    "oo" => ["00"]
  }

  # QWERTY keyboard layout for typo simulation
  @qwerty_adjacents %{
    ?1 => ~c"2q",
    ?2 => ~c"3wq1",
    ?3 => ~c"4ew2",
    ?4 => ~c"5re3",
    ?5 => ~c"6tr4",
    ?6 => ~c"7yt5",
    ?7 => ~c"8uy6",
    ?8 => ~c"9iu7",
    ?9 => ~c"0oi8",
    ?0 => ~c"po9",
    ?q => ~c"12wa",
    ?w => ~c"3esaq2",
    ?e => ~c"4rdsw3",
    ?r => ~c"5tfde4",
    ?t => ~c"6ygfr5",
    ?y => ~c"7uhgt6",
    ?u => ~c"8ijhy7",
    ?i => ~c"9okju8",
    ?o => ~c"0plki9",
    ?p => ~c"lo0",
    ?a => ~c"qwsz",
    ?s => ~c"edxzaw",
    ?d => ~c"rfcxse",
    ?f => ~c"tgvcdr",
    ?g => ~c"yhbvft",
    ?h => ~c"ujnbgy",
    ?j => ~c"ikmnhu",
    ?k => ~c"olmji",
    ?l => ~c"kop",
    ?z => ~c"asx",
    ?x => ~c"zsdc",
    ?c => ~c"xdfv",
    ?v => ~c"cfgb",
    ?b => ~c"vghn",
    ?n => ~c"bhjm",
    ?m => ~c"njk"
  }

  # High-value keywords for identity, IT/helpdesk, recruiting, legal, and billing lures
  @priority_keywords ~w(
    login signin auth sso okta passkey mfa 2fa password verify
    account access internal portal support help helpdesk servicedesk ticket tickets
    security alert update confirm mail webmail office365 m365 ms365 azure salesforce
    zendesk workday billing payment invoice claims report legal legaldept
    hr hire hires hiring career careers job jobs recruiting interview onboarding
    customer admin service notification
    disable cancel authorize commercial treasury cybermonday
  )

  # Load TLDs and keywords at compile time
  @external_resource tlds_path = Path.join(:code.priv_dir(:domaintwistex), "tlds.txt")
  @external_resource keywords_path = Path.join(:code.priv_dir(:domaintwistex), "keywords.txt")

  @external_resource pl_keywords_path =
                       Path.join([:code.priv_dir(:domaintwistex), "keywords", "pl.txt"])

  @external_resource es_keywords_path =
                       Path.join([:code.priv_dir(:domaintwistex), "keywords", "es.txt"])

  @external_resource fr_keywords_path =
                       Path.join([:code.priv_dir(:domaintwistex), "keywords", "fr.txt"])

  @external_resource it_keywords_path =
                       Path.join([:code.priv_dir(:domaintwistex), "keywords", "it.txt"])

  @external_resource de_keywords_path =
                       Path.join([:code.priv_dir(:domaintwistex), "keywords", "de.txt"])

  @external_resource crypto_keywords_path =
                       Path.join([:code.priv_dir(:domaintwistex), "keywords", "crypto.txt"])

  @external_resource cloud_keywords_path =
                       Path.join([:code.priv_dir(:domaintwistex), "keywords", "cloud.txt"])

  @external_resource travel_keywords_path =
                       Path.join([:code.priv_dir(:domaintwistex), "keywords", "travel.txt"])

  @external_resource dev_keywords_path =
                       Path.join([:code.priv_dir(:domaintwistex), "keywords", "dev.txt"])

  @tlds tlds_path |> File.read!() |> String.split("\n", trim: true)
  @raw_keywords keywords_path |> File.read!() |> String.split("\n", trim: true)
  @keywords (@raw_keywords ++ @priority_keywords) |> Enum.uniq() |> Enum.sort()

  @locale_keywords %{
    "pl" => pl_keywords_path |> File.read!() |> String.split("\n", trim: true),
    "es" => es_keywords_path |> File.read!() |> String.split("\n", trim: true),
    "fr" => fr_keywords_path |> File.read!() |> String.split("\n", trim: true),
    "it" => it_keywords_path |> File.read!() |> String.split("\n", trim: true),
    "de" => de_keywords_path |> File.read!() |> String.split("\n", trim: true)
  }

  @keyword_packs %{
    "crypto" => crypto_keywords_path |> File.read!() |> String.split("\n", trim: true),
    "cloud" => cloud_keywords_path |> File.read!() |> String.split("\n", trim: true),
    "travel" => travel_keywords_path |> File.read!() |> String.split("\n", trim: true),
    "dev" => dev_keywords_path |> File.read!() |> String.split("\n", trim: true)
  }

  # Capped generic words stacked with caller-supplied :products tokens.
  @product_keywords ~w(online web login app)

  # Short tokens that are too noisy for every Keyword join. They are not in
  # keywords.txt. Hyphen-only tokens never glue to the brand. Suffix-only
  # tokens are a bare or hyphenated ending (`<brand>pl`, `<brand>-bf`).
  # Hyphen-prefix-only tokens only emit `<kw>-<brand>` (`use-claude`).
  @hyphen_keywords ~w(ai ia)
  @hyphen_prefix_keywords ~w(use)
  @suffix_keywords ~w(pl de)
  @hyphen_suffix_keywords ~w(bf)

  # Curated default TLD set: high-traffic gTLDs/ccTLDs plus TLDs commonly
  # abused for phishing, recruiting, claims, and legal pretexts.
  # Use `tlds: :all` for the full public suffix list.
  @common_tlds ~w(
    com net org info biz co io ai app dev xyz online site top shop store tech cloud
    live me us uk co.uk org.uk ca de fr es it nl be ch at se no dk fi pl pt ie eu
    ru ua cz sk hu ro gr tr il in cn hk tw jp kr sg my id ph th vn au com.au nz
    co.nz br com.br mx com.mx ar cl pe za ng ke eg ae sa qa mobi pro name tv cc ws
    la to fm am gg im ly vip club icu work link guide click space website fun network
    email support help services solutions group digital agency company global world
    one inc llc ltd media news blog page bank finance money pay security cyou buzz
    rest cfd sbs bond monster zip mov lol life today host press best run
    career careers jobs claims report legal law attorney
    us.com eu.com eu.cc uk.com de.com it.com co.com gr.com us.org
  )
  @common_tlds Enum.filter(@common_tlds, &(&1 in @tlds))

  # CentralNic-style private suffixes. The evidenced ones are also in
  # `@common_tlds`. `tlds: :pseudo` adds the rest of the class on top of common.
  @pseudo_tlds ~w(
    us.com eu.com eu.cc uk.com de.com it.com co.com gr.com
    cn.com sa.com za.com br.com ru.com jpn.com
    us.org gb.net com.de
  )
  @pseudo_tlds Enum.filter(@pseudo_tlds, &(&1 in @tlds))
  @common_tld_set MapSet.new(@common_tlds)

  @compound_my_suffixes ~w(
    sso internal access acess portal okta login auth mfa passkey
    helpdesk support account hr careers work benefits legal
  )

  # Registrable lure names attested with the client as the left-most label.
  # These are finite. Digit padding and random letter suffixes are not.
  @lure_registrations [
    {"getpasskey", "com"},
    {"getpasskeys", "com"},
    {"getpasskeys", "org"},
    {"trypasskey", "com"},
    {"passkey-only", "com"},
    {"passkeysonly", "com"},
    {"passkeys-only", "com"},
    {"linkpasskey", "com"},
    {"passkeylink", "com"},
    {"okta-ssolink", "com"},
    {"passkeymigration", "com"},
    {"authorize-okta", "com"},
    {"admin-okta", "com"},
    {"ms365sso", "com"},
    {"passkey-m365", "com"},
    {"setupsso", "com"},
    {"passkeyhelpdesk", "com"},
    {"passkeysetup", "com"},
    {"passkeywork", "com"},
    {"enrollms", "com"},
    {"rsvpconnect-events", "com"},
    {"addmypasskey", "com"},
    {"passkeyadd", "com"},
    {"passkeydeploy", "com"},
    {"mountmykey", "com"},
    {"mail-verify-center", "com"},
    {"verify-center", "com"},
    {"verifycenter", "com"},
    {"mailverify", "com"},
    {"com-gift-cards", "com"},
    {"moible", "online"},
    {"depositsecure", "site"},
    {"refund", "ac"},
    {"mobiles", "forum"},
    {"securecase", "us"},
    {"caseportal", "site"},
    {"insuredgate", "xyz"},
    {"offical", "info"},
    {"offical", "one"},
    {"verify-notice", "site"}
  ]

  @thematic_host_labels ~w(it helpdesk sso)
  @thematic_host_tlds ~w(support help)

  @roman_pairs [
    {"20", "xx"},
    {"19", "xix"},
    {"18", "xviii"},
    {"17", "xvii"},
    {"16", "xvi"},
    {"15", "xv"},
    {"14", "xiv"},
    {"13", "xiii"},
    {"12", "xii"},
    {"11", "xi"},
    {"10", "x"},
    {"9", "ix"},
    {"8", "viii"},
    {"7", "vii"},
    {"6", "vi"},
    {"5", "v"},
    {"4", "iv"},
    {"3", "iii"},
    {"2", "ii"},
    {"1", "i"}
  ]

  @spelled_pairs [
    {"10", "ten"},
    {"9", "nine"},
    {"8", "eight"},
    {"7", "seven"},
    {"6", "six"},
    {"5", "five"},
    {"4", "four"},
    {"3", "three"},
    {"2", "two"},
    {"1", "one"}
  ]

  @typo_depth_cap 48
  @numeric_affix_range 1..99
  @brand_typo_min_length 6
  @brand_typo_keyword_cap 10_000
  @collapsed_suffix_tlds ~w(com org online)

  @dot_infixes ~w(mfa sso passkey)
  @dot_abuse_tlds ~w(com icu org sbs cfd)
  @locale_watch_tlds ~w(sbs cfd lol shop top click)

  @hosted_default_suffixes ["pages.dev", "vercel.app", "netlify.app"]
  @hosted_keywords ~w(
    sso login auth okta passkey mfa portal support helpdesk verify
    careers hires hiring interview legal claims
  )

  @type permutation :: %{
          required(:fqdn) => String.t(),
          required(:tld) => String.t(),
          required(:kind) => String.t(),
          optional(:unicode) => String.t()
        }

  @doc """
  Returns the list of all permutation kind names.
  """
  @spec kinds() :: [String.t()]
  def kinds, do: @kinds

  @doc """
  Returns the curated default TLD list used by the `Tld` permutation.
  """
  @spec common_tlds() :: [String.t()]
  def common_tlds, do: @common_tlds

  @doc """
  Returns the full built-in keyword list used by default `Keyword` runs.
  """
  @spec keywords() :: [String.t()]
  def keywords, do: @keywords

  @doc """
  Returns the private-suffix group (`us.com`, `it.com`, and the rest of that class).
  """
  @spec pseudo_tlds() :: [String.t()]
  def pseudo_tlds, do: @pseudo_tlds

  @doc """
  Returns locale keyword packs keyed by country code (`"pl"`, `"es"`, `"fr"`, `"it"`, `"de"`).

  A pack is applied to a client whose public suffix ends in that country
  code, or when `:locale` names the pack. Packs stay out of `keywords/0`.
  """
  @spec locale_keywords() :: %{optional(String.t()) => [String.t()]}
  def locale_keywords, do: @locale_keywords

  @doc """
  Returns opt-in vertical keyword packs keyed by pack name (`"crypto"`, `"cloud"`, `"travel"`, `"dev"`).

  Enable packs via `:keyword_packs`. Packs stay out of `keywords/0`.
  """
  @spec keyword_packs() :: %{optional(String.t()) => [String.t()]}
  def keyword_packs, do: @keyword_packs

  @doc """
  Returns the default PaaS / free-hosting suffixes used by `Hosted`.
  """
  @spec hosted_suffixes() :: [String.t()]
  def hosted_suffixes, do: @hosted_default_suffixes

  @doc """
  Returns the built-in lure and carrier registrations (`{label, tld}` pairs)
  used by `SubdomainPrefix`.
  """
  @spec lure_registrations() :: [{String.t(), String.t()}]
  def lure_registrations, do: @lure_registrations

  @doc """
  Returns the prioritized high-signal phishing, SSO, recruiting, and legal keyword list.
  """
  @spec priority_keywords() :: [String.t()]
  def priority_keywords, do: @priority_keywords

  @doc """
  Generates all domain permutations for a given domain.

  Returns a list of maps with `:fqdn`, `:tld`, and `:kind` keys (plus
  `:unicode` for internationalized permutations).

  ## Options

    * `:tlds` - TLDs for the `Tld` permutation: `:common` (default, curated
      list, including evidenced private suffixes such as `us.com`), `:pseudo`
      (common plus the rest of the private-suffix class), `:all` (full public
      suffix list), or a list of strings
    * `:faux_tld` - Include FauxTld permutations (default: false)
    * `:double_vowel` - Include DoubleVowelInsertion (default: true)
    * `:vowel_shuffle` - Include VowelShuffle (default: false, up to 625 entries)
    * `:keywords` - `:default` (full built-in list), `:priority` (high-value subset),
      or a custom list of keyword strings
    * `:priority_keywords_only` - Alias for `keywords: :priority` (default: false)
    * `:extra_keywords` - Additional keyword strings appended to `:keywords` (default: `[]`)
    * `:keyword_packs` - Opt-in vertical keyword packs (e.g. `[:crypto, :cloud, :travel, :dev]`)
      appended to `Keyword`, `Hosted`, `NumericAffix`, `BrandTypoKeyword`, and `CollapsedSuffix`
      (default: `[]`)
    * `:products` - Per-brand sub-product names (e.g. `["teams", "outlook", "azure", "iis"]`)
      emitted under `Keyword` as `<brand>-<product>`, `<brand><product>helpdesk`, and stacked with
      `online`, `web`, `login`, and `app` (`<brand>-<product>-<kw>`, `<brand>-<kw><product>`,
      `<brand>-<kw>-<product>`) (default: `[]`)
    * `:aliases` - Short brand tokens or tickers (e.g. `["vrtx"]`, `["night"]`, `["graph"]`)
      run through `Keyword`, `Compound`, `SubdomainPrefix`, `Hosted`, `NumericAffix`,
      `BrandTypoKeyword`, and `CollapsedSuffix` only (default: `[]`)
    * `:keyword_tlds` - Extra TLDs for `Keyword` permutations: `:default` (runs
      priority keywords against `.com` when the target is non-`.com`), `[]`
      (target TLD only), or a list of TLD strings
    * `:keyword_tlds_scope` - `:active` (default, uses active `:keywords` list)
      or `:priority` (uses priority + `:extra_keywords` on explicit `:keyword_tlds`)
    * `:compound` - Include two-sided `Compound` templates (default: true)
    * `:subdomain_prefix` - Include `SubdomainPrefix` candidates, where the
      client label sits in front of a known lure name (default: true)
    * `:locale` - `:auto` (default, uses the pack for the client suffix's
      country code), `false`, or a pack code such as `"pl"`
    * `:cyrillic` - Include Cyrillic single-char and whole-script homoglyphs (default: true)
    * `:hosted` - Include `Hosted` PaaS subdomain candidates; also appends active
      `:keyword_packs` labels (default: false)
    * `:hosted_suffixes` - PaaS suffixes for `Hosted` (default: `["pages.dev", "vercel.app", "netlify.app"]`)
    * `:lure_roots` - Extra `SubdomainPrefix` registrations appended to
      `lure_registrations/0`, as `"label.tld"` strings or `{label, tld}` pairs
      (default: `[]`)
    * `:years` - Prefix priority keywords with this year and the next
      (`2026-login-brand`, default: false)
    * `:keyword_typos` - Also join transposition, repetition, and omission of
      priority keywords onto the brand (default: false)
    * `:numeral_swap` - Include `NumeralSwap` for digit runs at a label edge
      or a hyphen (default: false)
    * `:spelled_numbers` - With `NumeralSwap`, also use English number words
      (default: false)
    * `:token_reorder` - Include `TokenReorder` (default: false). Hyphenated
      labels are split automatically. Pass `:reorder_parts` for a closed
      compound such as `["jersey", "mikes"]`
    * `:reorder_parts` - Brand tokens to reorder (default: `[]`)
    * `:typo_depth` - `1` (default) or `2`. Depth 2 applies a second omission,
      repetition, or replacement on labels of 5–12 characters, capped at 48
      extra names per kind
    * `:numeric_affix` - Include `NumericAffix` 1–99 counters on hyphenated
      keyword+brand pairs across the target domain, `:aliases`, explicit
      `:keyword_tlds`, and `:hosted_suffixes` when `hosted: true`; capped to
      priority keywords plus active packs unless `:keywords` is an explicit list
      (default: false)
    * `:brand_typo_keywords` - Include `BrandTypoKeyword` one-edit brand typos
      (plus brand plural) paired with hyphenated keywords for brands of 6+
      characters; capped to priority keywords plus active packs unless `:keywords`
      is an explicit list and bounded at 10,000 entries per target+TLD (default: false)
    * `:collapsed_suffix` - Include `CollapsedSuffix` for multi-part public
      suffixes (`gov.il` -> `govil`, `co.uk` -> `couk`) appended to the brand
      and priority/`doc`/`document` keywords on `.com`, `.org`, and `.online`
      (default: false)
    * `:kinds` - Only generate these kinds, as strings (`"Homoglyph"`) or
      atoms (`:homoglyph`). Overrides the boolean kind toggles above.

  ## Examples

      iex> perms = DomainTwistex.Permutate.generate_permutations("example.com")
      iex> Enum.any?(perms, &(&1.fqdn == "exmaple.com"))
      true

  """
  @spec generate_permutations(String.t(), keyword()) :: [permutation()]
  def generate_permutations(fqdn, opts \\ []) do
    validate_perm_opts!(opts)
    original = fqdn |> Domain.normalize() |> Domain.registrable()
    {domain, tld} = Domain.split(original)
    original_ascii = IDNA.to_ascii(original)

    opts
    |> enabled_kinds()
    |> Stream.flat_map(&generator(&1, domain, tld, opts))
    |> Stream.map(&to_ascii/1)
    |> Stream.reject(&(invalid_fqdn?(&1) or &1.fqdn == original_ascii))
    |> Stream.uniq_by(& &1.fqdn)
    |> Enum.to_list()
  end

  # =============================================================================
  # Option & Kind selection
  # =============================================================================

  defp validate_perm_opts!(opts) do
    case Keyword.get(opts, :keywords, :default) do
      k when k in [nil, :default, :all, :priority] -> :ok
      list when is_list(list) -> :ok
      bad -> raise ArgumentError, "invalid :keywords option: #{inspect(bad)}"
    end

    case Keyword.get(opts, :extra_keywords, []) do
      list when is_list(list) -> :ok
      bad -> raise ArgumentError, "invalid :extra_keywords option: #{inspect(bad)}"
    end

    case Keyword.get(opts, :aliases, []) do
      list when is_list(list) -> :ok
      bad -> raise ArgumentError, "invalid :aliases option: #{inspect(bad)}"
    end

    case Keyword.get(opts, :products, []) do
      list when is_list(list) -> :ok
      bad -> raise ArgumentError, "invalid :products option: #{inspect(bad)}"
    end

    case Keyword.get(opts, :keyword_tlds, :default) do
      v when v in [:default, nil, false] -> :ok
      list when is_list(list) -> :ok
      bad -> raise ArgumentError, "invalid :keyword_tlds option: #{inspect(bad)}"
    end

    case Keyword.get(opts, :keyword_tlds_scope, :active) do
      s when s in [:active, :priority] -> :ok
      bad -> raise ArgumentError, "invalid :keyword_tlds_scope option: #{inspect(bad)}"
    end

    case Keyword.get(opts, :hosted_suffixes, @hosted_default_suffixes) do
      list when is_list(list) -> :ok
      bad -> raise ArgumentError, "invalid :hosted_suffixes option: #{inspect(bad)}"
    end

    case Keyword.get(opts, :lure_roots, []) do
      list when is_list(list) -> :ok
      bad -> raise ArgumentError, "invalid :lure_roots option: #{inspect(bad)}"
    end

    case Keyword.get(opts, :reorder_parts, []) do
      list when is_list(list) -> :ok
      bad -> raise ArgumentError, "invalid :reorder_parts option: #{inspect(bad)}"
    end

    for {key, default} <- [
          years: false,
          keyword_typos: false,
          numeral_swap: false,
          spelled_numbers: false,
          token_reorder: false,
          numeric_affix: false,
          brand_typo_keywords: false,
          collapsed_suffix: false
        ] do
      case Keyword.get(opts, key, default) do
        value when is_boolean(value) -> :ok
        bad -> raise ArgumentError, "invalid #{inspect(key)} option: #{inspect(bad)}"
      end
    end

    case Keyword.get(opts, :typo_depth, 1) do
      depth when depth in [1, 2] -> :ok
      bad -> raise ArgumentError, "invalid :typo_depth option: #{inspect(bad)}"
    end

    case Keyword.get(opts, :tlds, :common) do
      value when value in [:common, :pseudo, :all] -> :ok
      list when is_list(list) -> :ok
      bad -> raise ArgumentError, "invalid :tlds option: #{inspect(bad)}"
    end

    validate_locale!(Keyword.get(opts, :locale, :auto))
    validate_keyword_packs!(Keyword.get(opts, :keyword_packs, []))
    :ok
  end

  defp validate_keyword_packs!(packs) when is_list(packs) do
    Enum.each(packs, fn
      pack when is_atom(pack) or is_binary(pack) ->
        key = pack |> to_string() |> String.trim() |> String.downcase()

        unless Map.has_key?(@keyword_packs, key) do
          known = @keyword_packs |> Map.keys() |> Enum.sort() |> Enum.join(", ")

          raise ArgumentError,
                "unknown :keyword_packs entry #{inspect(pack)}; known packs: #{known}"
        end

      bad ->
        raise ArgumentError, "invalid :keyword_packs entry: #{inspect(bad)}"
    end)

    :ok
  end

  defp validate_keyword_packs!(bad),
    do: raise(ArgumentError, "invalid :keyword_packs option: #{inspect(bad)}")

  defp validate_locale!(value) when value in [:auto, nil, false], do: :ok

  defp validate_locale!(code) when is_atom(code) or is_binary(code) do
    key = code |> to_string() |> String.trim() |> String.downcase()

    if Map.has_key?(@locale_keywords, key) do
      :ok
    else
      known = @locale_keywords |> Map.keys() |> Enum.sort() |> Enum.join(", ")
      raise ArgumentError, "unknown :locale #{inspect(code)}; known locales: #{known}"
    end
  end

  defp validate_locale!(bad), do: raise(ArgumentError, "invalid :locale option: #{inspect(bad)}")

  defp enabled_kinds(opts) do
    case Keyword.get(opts, :kinds) do
      nil ->
        Enum.filter(@kinds, fn
          "FauxTld" -> Keyword.get(opts, :faux_tld, false)
          "VowelShuffle" -> Keyword.get(opts, :vowel_shuffle, false)
          "DoubleVowelInsertion" -> Keyword.get(opts, :double_vowel, true)
          "Compound" -> Keyword.get(opts, :compound, true)
          "SubdomainPrefix" -> Keyword.get(opts, :subdomain_prefix, true)
          "Hosted" -> Keyword.get(opts, :hosted, false)
          "NumeralSwap" -> Keyword.get(opts, :numeral_swap, false)
          "TokenReorder" -> Keyword.get(opts, :token_reorder, false)
          "NumericAffix" -> Keyword.get(opts, :numeric_affix, false)
          "BrandTypoKeyword" -> Keyword.get(opts, :brand_typo_keywords, false)
          "CollapsedSuffix" -> Keyword.get(opts, :collapsed_suffix, false)
          _ -> true
        end)

      kinds ->
        wanted = MapSet.new(kinds, &kind_name/1)
        Enum.filter(@kinds, &MapSet.member?(wanted, &1))
    end
  end

  defp kind_name(kind) when is_atom(kind), do: kind |> Atom.to_string() |> Macro.camelize()
  defp kind_name(kind) when is_binary(kind), do: kind

  defp generator("Addition", d, t, _), do: addition(d, t)
  defp generator("Bitsquatting", d, t, _), do: bitsquatting(d, t)
  defp generator("Homoglyph", d, t, opts), do: homoglyph(d, t, opts)
  defp generator("Hyphenation", d, t, _), do: hyphenation(d, t)
  defp generator("HyphenationTldBoundary", d, t, _), do: hyphenation_tld_boundary(d, t)
  defp generator("Insertion", d, t, _), do: insertion(d, t)
  defp generator("Omission", d, t, opts), do: deepen(omission(d, t), d, t, opts, &omission/2)

  defp generator("Repetition", d, t, opts),
    do: deepen(repetition(d, t), d, t, opts, &repetition/2)

  defp generator("Replacement", d, t, opts),
    do: deepen(replacement(d, t), d, t, opts, &replacement/2)

  defp generator("Subdomain", d, t, _), do: subdomain(d, t)
  defp generator("Transposition", d, t, _), do: transposition(d, t)
  defp generator("VowelSwap", d, t, _), do: vowel_swap(d, t)
  defp generator("VowelShuffle", d, t, _), do: vowel_shuffle(d, t)
  defp generator("DoubleVowelInsertion", d, t, _), do: double_vowel_insertion(d, t)
  defp generator("Mapped", d, t, _), do: mapped(d, t)
  defp generator("FauxTld", d, t, opts), do: faux_tld(d, t, tld_list(opts))
  defp generator("Tld", d, _t, opts), do: tld_swap(d, tld_list(opts))
  defp generator("Keyword", d, t, opts), do: keyword(d, t, opts)
  defp generator("Compound", d, t, opts), do: compound(d, t, opts)
  defp generator("SubdomainPrefix", d, t, opts), do: subdomain_prefix(d, t, opts)
  defp generator("Hosted", d, _t, opts), do: hosted(d, opts)
  defp generator("NumeralSwap", d, t, opts), do: numeral_swap(d, t, opts)
  defp generator("TokenReorder", d, t, opts), do: token_reorder(d, t, opts)
  defp generator("NumericAffix", d, t, opts), do: numeric_affix(d, t, opts)
  defp generator("BrandTypoKeyword", d, t, opts), do: brand_typo_keyword(d, t, opts)
  defp generator("CollapsedSuffix", d, t, opts), do: collapsed_suffix(d, t, opts)

  defp tld_list(opts) do
    case Keyword.get(opts, :tlds, :common) do
      :common -> @common_tlds
      :pseudo -> Enum.uniq(@common_tlds ++ @pseudo_tlds)
      :all -> @tlds
      list when is_list(list) -> normalize_tlds(list)
    end
  end

  defp deepen(perms, domain, tld, opts, fun) do
    perms = Enum.to_list(perms)

    if Keyword.get(opts, :typo_depth, 1) == 2 and byte_size(domain) in 5..12 do
      extra =
        perms
        |> Enum.map(&label_from_perm(&1, tld))
        |> Enum.uniq()
        |> Enum.reject(&(&1 == domain or &1 == ""))
        |> Enum.flat_map(&fun.(&1, tld))
        |> Enum.take(@typo_depth_cap)

      perms ++ extra
    else
      perms
    end
  end

  defp label_from_perm(%{fqdn: fqdn}, tld), do: String.replace_suffix(fqdn, "." <> tld, "")

  defp active_keywords(opts) do
    base =
      case Keyword.get(opts, :keywords) do
        k when k in [nil, :default, :all] ->
          if Keyword.get(opts, :priority_keywords_only, false),
            do: @priority_keywords,
            else: @keywords

        :priority ->
          @priority_keywords

        list when is_list(list) ->
          normalize_tokens(list)
      end

    extra = opts |> Keyword.get(:extra_keywords, []) |> normalize_tokens()
    Enum.uniq(base ++ extra ++ pack_keywords(opts))
  end

  defp keyword_locale_words(tld, opts) do
    words = locale_words(tld, opts)

    cond do
      words == [] -> []
      explicit_locale?(opts) or builtin_keywords?(opts) -> words
      true -> []
    end
  end

  defp builtin_keywords?(opts) do
    case Keyword.get(opts, :keywords) do
      value when value in [nil, :default, :all, :priority] -> true
      _ -> false
    end
  end

  defp explicit_locale?(opts) do
    case Keyword.get(opts, :locale, :auto) do
      value when value in [:auto, nil, false] -> false
      _ -> true
    end
  end

  defp locale_words(tld, opts) do
    case Keyword.get(opts, :locale, :auto) do
      value when value in [false, nil] ->
        []

      :auto ->
        Map.get(@locale_keywords, tld_country(tld), [])

      code when is_atom(code) or is_binary(code) ->
        key = code |> to_string() |> String.trim() |> String.downcase()
        Map.fetch!(@locale_keywords, key)
    end
  end

  defp tld_country(tld), do: tld |> String.split(".") |> List.last()

  defp priority_with_extra_keywords(opts) do
    extra = opts |> Keyword.get(:extra_keywords, []) |> normalize_tokens()
    Enum.uniq(@priority_keywords ++ extra ++ pack_keywords(opts))
  end

  defp pack_keywords(opts) do
    opts
    |> Keyword.get(:keyword_packs, [])
    |> Enum.flat_map(fn pack ->
      key = pack |> to_string() |> String.trim() |> String.downcase()
      Map.fetch!(@keyword_packs, key)
    end)
    |> Enum.uniq()
  end

  defp alias_tokens(domain, opts) do
    opts
    |> Keyword.get(:aliases, [])
    |> Enum.map(fn raw ->
      norm = Domain.normalize(to_string(raw))
      if String.contains?(norm, "."), do: elem(Domain.split(norm), 0), else: norm
    end)
    |> Enum.reject(&(&1 == "" or &1 == domain))
    |> Enum.uniq()
  end

  defp extra_keyword_tlds(tld, opts) do
    case Keyword.get(opts, :keyword_tlds, :default) do
      :default ->
        if tld != "com" do
          kws =
            case Keyword.get(opts, :keywords) do
              list when is_list(list) -> active_keywords(opts)
              _ -> priority_with_extra_keywords(opts)
            end

          [{"com", kws}]
        else
          []
        end

      v when v in [nil, false, []] ->
        []

      list when is_list(list) ->
        kws =
          case Keyword.get(opts, :keyword_tlds_scope, :active) do
            :priority -> priority_with_extra_keywords(opts)
            :active -> active_keywords(opts)
          end

        list
        |> normalize_tlds()
        |> Enum.reject(&(&1 == tld))
        |> Enum.map(&{&1, kws})
    end
  end

  defp normalize_tokens(list) do
    list
    |> Enum.map(&(&1 |> to_string() |> String.trim() |> String.downcase()))
    |> Enum.reject(&(&1 == ""))
    |> Enum.uniq()
  end

  defp normalize_tlds(list) do
    list
    |> Enum.map(
      &(&1
        |> to_string()
        |> String.trim()
        |> String.trim_leading(".")
        |> String.downcase())
    )
    |> Enum.reject(&(&1 == ""))
    |> Enum.uniq()
  end

  # =============================================================================
  # Validation
  # =============================================================================

  defp to_ascii(%{fqdn: fqdn} = perm) do
    case IDNA.to_ascii(fqdn) do
      ^fqdn -> perm
      ascii -> Map.merge(perm, %{fqdn: ascii, unicode: fqdn})
    end
  end

  defp invalid_fqdn?(%{fqdn: fqdn}) do
    fqdn == "" or byte_size(fqdn) > 253 or
      fqdn |> String.split(".") |> Enum.any?(&invalid_label?/1)
  end

  defp invalid_label?(label) do
    label == "" or byte_size(label) > 63 or
      String.starts_with?(label, "-") or String.ends_with?(label, "-") or
      (String.slice(label, 2, 2) == "--" and not String.starts_with?(label, "xn--"))
  end

  # =============================================================================
  # Helpers
  # =============================================================================

  defp perm(chars, tld, kind) when is_list(chars), do: perm(List.to_string(chars), tld, kind)
  defp perm(name, tld, kind), do: %{fqdn: "#{name}.#{tld}", tld: tld, kind: kind}

  defp insert_at(chars, i, c) do
    {before, after_chars} = Enum.split(chars, i)
    before ++ [c | after_chars]
  end

  # =============================================================================
  # Permutation Generators
  # =============================================================================

  # Addition: Append a-z to domain
  defp addition(domain, tld) do
    Stream.map(@ascii_lower, &perm(domain <> <<&1>>, tld, "Addition"))
  end

  # Bitsquatting: Single bit flips at each position
  defp bitsquatting(domain, tld) do
    chars = String.to_charlist(domain)

    for {c, idx} <- Enum.with_index(chars),
        mask <- 0..7,
        squatted = Bitwise.bxor(c, Bitwise.bsl(1, mask)),
        squatted in ?a..?z or squatted in ?0..?9 or squatted == ?- do
      chars |> List.replace_at(idx, squatted) |> perm(tld, "Bitsquatting")
    end
  end

  # Hyphenation: Add hyphens between characters.
  # Labels of 3 or 4 alphanumerics also get the fully hyphenated form (`d-h-l`).
  defp hyphenation(domain, tld) do
    chars = String.to_charlist(domain)

    single =
      for i <- 1..(length(chars) - 1)//1 do
        chars |> insert_at(i, ?-) |> perm(tld, "Hyphenation")
      end

    single ++ full_hyphenation(chars, tld)
  end

  defp full_hyphenation(chars, tld) when length(chars) in 3..4 do
    if Enum.all?(chars, &(&1 in ?a..?z or &1 in ?0..?9)) do
      [perm(Enum.intersperse(chars, ?-), tld, "Hyphenation")]
    else
      []
    end
  end

  defp full_hyphenation(_chars, _tld), do: []

  # Hyphenation at TLD boundary (for multi-part TLDs)
  defp hyphenation_tld_boundary(domain, tld) do
    case String.split(tld, ".", parts: 2) do
      [first, rest] -> [perm("#{domain}-#{first}", rest, "HyphenationTldBoundary")]
      _ -> []
    end
  end

  # Insertion: Insert keyboard-adjacent characters
  defp insertion(domain, tld) do
    chars = String.to_charlist(domain)

    for {c, i} <- Enum.with_index(chars),
        adj <- Map.get(@qwerty_adjacents, c, []),
        pos <- [i, i + 1] do
      chars |> insert_at(pos, adj) |> perm(tld, "Insertion")
    end
  end

  # Omission: Remove single characters
  defp omission(domain, tld) do
    chars = String.to_charlist(domain)

    for i <- 0..(length(chars) - 1)//1 do
      chars |> List.delete_at(i) |> perm(tld, "Omission")
    end
  end

  # Repetition: Repeat characters
  defp repetition(domain, tld) do
    chars = String.to_charlist(domain)

    for {c, i} <- Enum.with_index(chars), c in ?a..?z or c in ?0..?9 do
      chars |> insert_at(i + 1, c) |> perm(tld, "Repetition")
    end
  end

  # Replacement: Replace with keyboard-adjacent characters
  defp replacement(domain, tld) do
    chars = String.to_charlist(domain)

    for {c, i} <- Enum.with_index(chars),
        adj <- Map.get(@qwerty_adjacents, c, []) do
      chars |> List.replace_at(i, adj) |> perm(tld, "Replacement")
    end
  end

  # Subdomain: Add dots to create fake subdomains
  defp subdomain(domain, tld) do
    chars = List.to_tuple(String.to_charlist(domain))

    for i <- 1..(tuple_size(chars) - 1)//1,
        elem(chars, i - 1) not in [?-, ?.],
        elem(chars, i) not in [?-, ?.] do
      chars |> Tuple.to_list() |> insert_at(i, ?.) |> perm(tld, "Subdomain")
    end
  end

  # Transposition: Swap adjacent characters
  defp transposition(domain, tld) do
    chars = String.to_charlist(domain)
    tuple = List.to_tuple(chars)

    for i <- 0..(tuple_size(tuple) - 2)//1,
        c1 = elem(tuple, i),
        c2 = elem(tuple, i + 1),
        c1 != c2 do
      chars
      |> List.replace_at(i, c2)
      |> List.replace_at(i + 1, c1)
      |> perm(tld, "Transposition")
    end
  end

  # Vowel Swap: Replace vowels with other vowels
  defp vowel_swap(domain, tld) do
    chars = String.to_charlist(domain)

    for {c, i} <- Enum.with_index(chars),
        c in @vowels_lower,
        vowel <- @vowels_lower,
        vowel != c do
      chars |> List.replace_at(i, vowel) |> perm(tld, "VowelSwap")
    end
  end

  # Vowel Shuffle: All vowel combinations over the first N vowels
  defp vowel_shuffle(domain, tld) do
    chars = String.to_charlist(domain)

    positions =
      for({c, i} <- Enum.with_index(chars), c in @vowels_lower, do: i)
      |> Enum.take(@vowel_shuffle_ceiling)

    case positions do
      [] ->
        []

      _ ->
        slot = positions |> Enum.with_index() |> Map.new()

        for combo <- cartesian_power(@vowels_lower, length(positions)) do
          combo = List.to_tuple(combo)

          chars
          |> Enum.with_index()
          |> Enum.map(fn {c, i} ->
            case slot do
              %{^i => s} -> elem(combo, s)
              _ -> c
            end
          end)
          |> perm(tld, "VowelShuffle")
        end
    end
  end

  defp cartesian_power(list, n), do: cartesian_power(list, n, [[]])
  defp cartesian_power(_list, 0, acc), do: acc

  defp cartesian_power(list, n, acc) do
    cartesian_power(list, n - 1, for(item <- list, rest <- acc, do: [item | rest]))
  end

  # Double Vowel Insertion: Insert vowel between adjacent vowels
  defp double_vowel_insertion(domain, tld) do
    chars = String.to_charlist(domain)
    tuple = List.to_tuple(chars)

    for i <- 0..(tuple_size(tuple) - 2)//1,
        elem(tuple, i) in @vowels_lower and elem(tuple, i + 1) in @vowels_lower,
        inserted <- @vowels_lower do
      chars |> insert_at(i + 1, inserted) |> perm(tld, "DoubleVowelInsertion")
    end
  end

  # Keyword: Common phishing, recruiting, SSO, IT, and legal keywords
  defp keyword(domain, tld, opts) do
    targets = [domain | alias_tokens(domain, opts)]

    kws = Enum.uniq(active_keywords(opts) ++ keyword_locale_words(tld, opts))
    tlds_and_keywords = [{tld, kws} | extra_keyword_tlds(tld, opts)]
    limited? = builtin_keywords?(opts)

    standard =
      Enum.flat_map(tlds_and_keywords, fn {target_tld, kws} ->
        Enum.flat_map(targets, fn b ->
          Enum.flat_map(kws, fn kw ->
            forms = [
              perm("#{b}-#{kw}", target_tld, "Keyword"),
              perm("#{b}#{kw}", target_tld, "Keyword"),
              perm("#{kw}-#{b}", target_tld, "Keyword"),
              perm("#{kw}#{b}", target_tld, "Keyword")
            ]

            doubled =
              case String.last(b) do
                last when is_binary(last) and last != "-" ->
                  [perm("#{b}#{last}#{kw}", target_tld, "Keyword")]

                _ ->
                  []
              end

            echoed =
              if MapSet.member?(@common_tld_set, kw) and kw != target_tld do
                [
                  perm("#{b}-#{kw}", kw, "Keyword"),
                  perm("#{b}#{kw}", kw, "Keyword")
                ]
              else
                []
              end

            forms ++ doubled ++ echoed
          end)
        end)
      end)

    extras =
      Enum.flat_map(targets, fn b ->
        limited = if limited?, do: limited_keyword_forms(b, tld), else: []

        typos =
          if Keyword.get(opts, :keyword_typos, false), do: keyword_typo_forms(b, tld), else: []

        years = if Keyword.get(opts, :years, false), do: year_keyword_forms(b, tld), else: []
        limited ++ typos ++ years
      end)

    product_forms =
      for {target_tld, _} <- tlds_and_keywords,
          b <- targets,
          product <- product_tokens(opts),
          entry <- product_keyword_forms(b, product, target_tld) do
        entry
      end

    standard ++ extras ++ product_forms
  end

  defp product_tokens(opts) do
    opts
    |> Keyword.get(:products, [])
    |> normalize_tokens()
    |> Enum.reject(&(&1 == "" or String.contains?(&1, ".")))
  end

  defp product_keyword_forms(brand, product, tld) do
    stacked =
      Enum.flat_map(@product_keywords, fn kw ->
        [
          perm("#{brand}-#{product}-#{kw}", tld, "Keyword"),
          perm("#{brand}-#{kw}#{product}", tld, "Keyword"),
          perm("#{brand}-#{kw}-#{product}", tld, "Keyword")
        ]
      end)

    [
      perm("#{brand}-#{product}", tld, "Keyword"),
      perm("#{brand}#{product}helpdesk", tld, "Keyword")
      | stacked
    ]
  end

  defp limited_keyword_forms(brand, tld) do
    hyphen =
      Enum.flat_map(@hyphen_keywords, fn kw ->
        [
          perm("#{brand}-#{kw}", tld, "Keyword"),
          perm("#{kw}-#{brand}", tld, "Keyword")
        ]
      end)

    hyphen_prefix =
      Enum.map(@hyphen_prefix_keywords, fn kw ->
        perm("#{kw}-#{brand}", tld, "Keyword")
      end)

    suffix =
      Enum.flat_map(@suffix_keywords, fn kw ->
        [
          perm("#{brand}#{kw}", tld, "Keyword"),
          perm("#{brand}-#{kw}", tld, "Keyword")
        ]
      end)

    hyphen_suffix =
      Enum.map(@hyphen_suffix_keywords, fn kw ->
        perm("#{brand}-#{kw}", tld, "Keyword")
      end)

    hyphen ++ hyphen_prefix ++ suffix ++ hyphen_suffix
  end

  defp keyword_typo_forms(brand, tld) do
    @priority_keywords
    |> Enum.concat(~w(group support login))
    |> Enum.uniq()
    |> Enum.filter(&(String.length(&1) >= 4 and not String.contains?(&1, "-")))
    |> Enum.flat_map(&typo_keyword_variants/1)
    |> Enum.uniq()
    |> Enum.flat_map(fn kw ->
      [
        perm("#{brand}-#{kw}", tld, "Keyword"),
        perm("#{brand}#{kw}", tld, "Keyword"),
        perm("#{kw}-#{brand}", tld, "Keyword"),
        perm("#{kw}#{brand}", tld, "Keyword")
      ]
    end)
  end

  defp typo_keyword_variants(keyword) do
    chars = String.to_charlist(keyword)
    last = length(chars) - 1

    transposed =
      for i <- 0..(last - 1)//1,
          c1 = Enum.at(chars, i),
          c2 = Enum.at(chars, i + 1),
          c1 != c2 do
        chars |> List.replace_at(i, c2) |> List.replace_at(i + 1, c1) |> List.to_string()
      end

    repeated =
      for {c, i} <- Enum.with_index(chars), c in ?a..?z do
        chars |> insert_at(i + 1, c) |> List.to_string()
      end

    omitted =
      for i <- 0..last//1 do
        chars |> List.delete_at(i) |> List.to_string()
      end

    transposed ++ repeated ++ omitted
  end

  defp year_keyword_forms(brand, tld) do
    year = Date.utc_today().year

    kws =
      @priority_keywords
      |> Enum.concat(~w(christmas xmas bonus giveaway rewards))
      |> Enum.uniq()

    for y <- [year, year + 1], kw <- kws do
      perm("#{y}-#{kw}-#{brand}", tld, "Keyword")
    end
  end

  # Compound: Two-sided and multi-affix combosquat wrappers
  defp compound(domain, tld, opts) do
    targets = [domain | alias_tokens(domain, opts)]

    tlds =
      if tld != "com" and Keyword.get(opts, :keyword_tlds, :default) not in [[], false, nil],
        do: [tld, "com"],
        else: [tld]

    for target_tld <- tlds,
        b <- targets,
        entry <- compound_for_brand(b, target_tld) do
      entry
    end
  end

  defp compound_for_brand(b, tld) do
    my_forms =
      Enum.flat_map(@compound_my_suffixes, fn kw ->
        [
          perm("my#{b}#{kw}", tld, "Compound"),
          perm("my-#{b}-#{kw}", tld, "Compound"),
          perm("my-#{b}#{kw}", tld, "Compound")
        ]
      end)

    templates =
      Enum.map(
        [
          "on#{b}zendesk",
          "on-#{b}-zendesk",
          "#{b}-my-salesforce",
          "#{b}mysalesforce",
          "oktalogin-#{b}",
          "#{b}-oktalogin",
          "#{b}-sso-login",
          "sso-login-#{b}",
          "workat#{b}",
          "work-at-#{b}",
          "careersat#{b}",
          "careers-at-#{b}",
          "lifeat#{b}careers",
          "workfor#{b}",
          "work-for-#{b}",
          "auth-#{b}careers",
          "join#{b}team",
          "#{b}careershub",
          "#{b}-careers-hub",
          "#{b}talentportal",
          "#{b}-hr-portal",
          "legal-dept-#{b}",
          "#{b}-legal-dept",
          "#{b}helpdeskchat",
          "onlinehelpdesk#{b}"
        ],
        &perm(&1, tld, "Compound")
      )

    my_forms ++ templates
  end

  # SubdomainPrefix: the client label in front of a known lure registration.
  # Digit runs and random suffixes are not generated; they are not a finite list.
  defp subdomain_prefix(domain, tld, opts) do
    targets = [domain | alias_tokens(domain, opts)]
    suffix_label = tld_country(tld)
    local = locale_words(tld, opts)

    Enum.flat_map(targets, fn brand ->
      lures =
        Enum.map(lure_registrations(opts), fn {label, lure_tld} ->
          perm("#{brand}.#{label}", lure_tld, "SubdomainPrefix")
        end)

      thematic =
        for host <- @thematic_host_labels, thematic_tld <- @thematic_host_tlds do
          perm("#{host}.#{brand}", thematic_tld, "SubdomainPrefix")
        end

      doubled =
        Enum.map(
          [
            "#{brand}.#{brand}-okta",
            "#{brand}.#{brand}-sso",
            "#{brand}.#{brand}-passkey",
            "#{brand}.#{brand}-accounts",
            "#{brand}.my#{brand}sso",
            "#{brand}.passkey-#{brand}",
            "#{brand}.accounts-#{brand}"
          ],
          &perm(&1, "com", "SubdomainPrefix")
        )

      dotted = [
        perm("#{brand}.#{tld}.getpasskey", "org", "SubdomainPrefix"),
        perm("#{brand}.#{tld}.setupsso", "com", "SubdomainPrefix")
      ]

      glance =
        for infix <- @dot_infixes, abuse <- @dot_abuse_tlds do
          perm("#{brand}.#{suffix_label}-#{infix}", abuse, "SubdomainPrefix")
        end

      tld_prefixed =
        for prefix <- Enum.uniq(["com", suffix_label]),
            target_tld <- Enum.uniq([tld | @dot_abuse_tlds]),
            label <- ["#{prefix}-#{brand}", "#{prefix}-#{brand}1"] do
          perm(label, target_tld, "SubdomainPrefix")
        end

      locale_names =
        for kw <- local, watch_tld <- @locale_watch_tlds do
          perm("#{brand}.#{kw}", watch_tld, "SubdomainPrefix")
        end

      orders =
        if "zamowienia" in local do
          [
            perm("#{brand}.e-zamowienia", "sbs", "SubdomainPrefix"),
            perm("#{brand}.e-zamowienia", "cfd", "SubdomainPrefix")
          ]
        else
          []
        end

      lures ++ thematic ++ doubled ++ dotted ++ glance ++ tld_prefixed ++ locale_names ++ orders
    end)
  end

  defp lure_registrations(opts) do
    extra =
      opts
      |> Keyword.get(:lure_roots, [])
      |> Enum.flat_map(&parse_lure_root/1)

    Enum.uniq(@lure_registrations ++ extra)
  end

  defp parse_lure_root({label, tld}) do
    label = label |> to_string() |> String.trim() |> String.downcase()
    tld = tld |> to_string() |> String.trim() |> String.trim_leading(".") |> String.downcase()
    if label == "" or tld == "", do: [], else: [{label, tld}]
  end

  defp parse_lure_root(raw) when is_binary(raw) do
    raw = raw |> String.trim() |> String.downcase() |> String.trim_leading(".")

    cond do
      raw == "" ->
        []

      String.contains?(raw, "|") ->
        case String.split(raw, "|", parts: 2) do
          [label, tld] -> parse_lure_root({label, tld})
          _ -> []
        end

      true ->
        case String.split(raw, ".", parts: 2) do
          [label, tld] -> parse_lure_root({label, tld})
          _ -> []
        end
    end
  end

  defp parse_lure_root(_), do: []

  # Hosted: Brand subdomains on free-hosting / PaaS suffixes
  defp hosted(domain, opts) do
    targets = [domain | alias_tokens(domain, opts)]
    extra_kws = pack_keywords(opts)

    suffixes =
      opts
      |> Keyword.get(:hosted_suffixes, @hosted_default_suffixes)
      |> normalize_tlds()

    for suffix <- suffixes,
        b <- targets,
        label <- hosted_labels(b, extra_kws) do
      perm(label, suffix, "Hosted")
    end
  end

  defp hosted_labels(b, extra_kws) do
    kws = Enum.uniq(@hosted_keywords ++ extra_kws)

    affixed =
      Enum.flat_map(kws, fn kw ->
        ["#{b}-#{kw}", "#{kw}-#{b}"]
      end)

    [b, "connect-pages-#{b}", "connect-#{b}" | affixed]
  end

  # TLD Swap: Different TLDs
  defp tld_swap(domain, tlds) do
    Stream.map(tlds, &perm(domain, &1, "Tld"))
  end

  # Faux TLD: TLD-like strings appended to the name
  defp faux_tld(domain, tld, tlds) do
    Stream.flat_map(tlds, fn tld_var ->
      faux = String.replace(tld_var, ".", "-")
      [perm("#{domain}-#{faux}", tld, "FauxTld"), perm("#{domain}#{faux}", tld, "FauxTld")]
    end)
  end

  # Mapped: Character to look-alike mappings, applied at each occurrence
  defp mapped(domain, tld) do
    for {key, values} <- @mapped,
        {pos, len} <- :binary.matches(domain, key),
        value <- values do
      before = binary_part(domain, 0, pos)
      rest = binary_part(domain, pos + len, byte_size(domain) - pos - len)
      perm(before <> value <> rest, tld, "Mapped")
    end
  end

  # Homoglyph: Visually similar Latin and Cyrillic characters
  defp homoglyph(domain, tld, opts) do
    chars = String.to_charlist(domain)

    latin =
      for {c, i} <- Enum.with_index(chars),
          g <- Map.get(@homoglyphs, c, []) do
        chars |> List.replace_at(i, g) |> perm(tld, "Homoglyph")
      end

    if Keyword.get(opts, :cyrillic, true) do
      cyrillic_single =
        for {c, i} <- Enum.with_index(chars),
            g <- Map.get(@cyrillic_homoglyphs, c, []) do
          chars |> List.replace_at(i, g) |> perm(tld, "Homoglyph")
        end

      latin ++ cyrillic_single ++ whole_script_cyrillic(chars, tld)
    else
      latin
    end
  end

  # NumeralSwap: Arabic digits at an edge or a hyphen, and the reverse Roman form.
  defp numeral_swap(domain, tld, opts) do
    spelled? = Keyword.get(opts, :spelled_numbers, false)
    forward = numeral_forward(domain, @roman_pairs)

    forward =
      if spelled?, do: forward ++ numeral_forward(domain, @spelled_pairs), else: forward

    backward = numeral_backward(domain, @roman_pairs)

    backward =
      if spelled?, do: backward ++ numeral_backward(domain, @spelled_pairs), else: backward

    (forward ++ backward)
    |> Enum.reject(&(&1 == domain or &1 == ""))
    |> Enum.uniq()
    |> Enum.map(&perm(&1, tld, "NumeralSwap"))
  end

  defp numeral_forward(label, pairs) do
    pair_map = Map.new(pairs, fn {digits, word} -> {digits, word} end)

    Regex.scan(~r/\d+/, label, return: :index)
    |> Enum.flat_map(fn [{start, len}] ->
      digits = binary_part(label, start, len)
      word = Map.get(pair_map, digits)

      if word && numeral_boundary?(label, start, len) do
        [replace_span(label, start, len, word)]
      else
        []
      end
    end)
  end

  defp numeral_backward(label, pairs) do
    tokens = String.split(label, "-")

    tokens
    |> Enum.with_index()
    |> Enum.reduce(tokens, fn {token, index}, acc ->
      case trailing_numeral(token, pairs) do
        nil ->
          acc

        replaced ->
          List.replace_at(acc, index, replaced)
      end
    end)
    |> then(fn replaced ->
      joined = Enum.join(replaced, "-")
      if joined == label, do: [], else: [joined]
    end)
  end

  defp trailing_numeral(token, pairs) do
    Enum.find_value(pairs, fn {digits, word} ->
      cond do
        token == word ->
          digits

        String.ends_with?(token, word) and String.length(word) >= 2 ->
          stem = String.slice(token, 0, String.length(token) - String.length(word))
          stem <> digits

        true ->
          nil
      end
    end)
  end

  defp numeral_boundary?(label, start, len) do
    at_start = start == 0
    at_end = start + len == byte_size(label)
    prev_hyphen = start > 0 and binary_part(label, start - 1, 1) == "-"
    next_hyphen = not at_end and binary_part(label, start + len, 1) == "-"
    at_start or at_end or prev_hyphen or next_hyphen
  end

  defp replace_span(label, start, len, word) do
    binary_part(label, 0, start) <>
      word <> binary_part(label, start + len, byte_size(label) - start - len)
  end

  # TokenReorder: swap caller-supplied parts, or the hyphen-separated tokens.
  defp token_reorder(domain, tld, opts) do
    parts =
      case reorder_parts(opts) do
        parts when length(parts) >= 2 -> parts
        _ -> hyphen_parts(domain)
      end

    cond do
      length(parts) < 2 or length(parts) > 3 ->
        []

      true ->
        original_glued = Enum.join(parts, "")
        original_hyphen = Enum.join(parts, "-")

        parts
        |> permutations_of()
        |> Enum.reject(&(&1 == parts))
        |> Enum.flat_map(fn order ->
          [
            perm(Enum.join(order, ""), tld, "TokenReorder"),
            perm(Enum.join(order, "-"), tld, "TokenReorder")
          ]
        end)
        |> Enum.reject(&(&1.fqdn in ["#{original_glued}.#{tld}", "#{original_hyphen}.#{tld}"]))
    end
  end

  defp reorder_parts(opts) do
    opts
    |> Keyword.get(:reorder_parts, [])
    |> normalize_tokens()
    |> Enum.reject(&(&1 == "" or String.contains?(&1, ".")))
  end

  defp hyphen_parts(domain) do
    if String.contains?(domain, "-") do
      domain
      |> String.split("-", trim: true)
      |> Enum.reject(&(&1 == ""))
    else
      []
    end
  end

  defp permutations_of([a, b]), do: [[a, b], [b, a]]

  defp permutations_of([a, b, c]) do
    [[a, b, c], [a, c, b], [b, a, c], [b, c, a], [c, a, b], [c, b, a]]
  end

  # NumericAffix: 1-2 digit counters on hyphenated keyword+brand pairs.
  # Capped to priority keywords plus active packs unless :keywords is an explicit list.
  defp numeric_affix(domain, tld, opts) do
    targets = [domain | alias_tokens(domain, opts)]

    kws =
      case Keyword.get(opts, :keywords) do
        list when is_list(list) -> active_keywords(opts)
        _ -> priority_with_extra_keywords(opts)
      end

    extra_tlds =
      case Keyword.get(opts, :keyword_tlds, :default) do
        list when is_list(list) -> normalize_tlds(list)
        _ -> []
      end

    hosted_tlds =
      if Keyword.get(opts, :hosted, false) do
        opts
        |> Keyword.get(:hosted_suffixes, @hosted_default_suffixes)
        |> normalize_tlds()
      else
        []
      end

    target_tlds = Enum.uniq([tld | extra_tlds ++ hosted_tlds])

    for target_tld <- target_tlds,
        b <- targets,
        kw <- kws,
        n <- @numeric_affix_range,
        label <- [
          "#{n}-#{kw}-#{b}",
          "#{kw}-#{b}#{n}",
          "#{kw}-#{b}-#{n}",
          "#{n}-#{b}-#{kw}",
          "#{b}-#{kw}#{n}",
          "#{b}-#{kw}-#{n}"
        ] do
      perm(label, target_tld, "NumericAffix")
    end
  end

  # BrandTypoKeyword: one-edit brand typos (plus brand plural) paired with hyphenated keywords.
  # Skips short labels (< 6 chars), scopes keywords to priority + extra + active packs unless
  # :keywords is explicit, and caps output per target+TLD.
  defp brand_typo_keyword(domain, tld, opts) do
    targets =
      [domain | alias_tokens(domain, opts)]
      |> Enum.filter(&(String.length(&1) >= @brand_typo_min_length))

    kws =
      case Keyword.get(opts, :keywords) do
        list when is_list(list) ->
          active_keywords(opts)

        _ ->
          extra = opts |> Keyword.get(:extra_keywords, []) |> normalize_tokens()
          Enum.uniq(pack_keywords(opts) ++ extra ++ @priority_keywords)
      end

    extra_tlds =
      case Keyword.get(opts, :keyword_tlds, :default) do
        :default -> if tld != "com", do: ["com"], else: []
        list when is_list(list) -> normalize_tlds(list)
        _ -> []
      end

    target_tlds = Enum.uniq([tld | extra_tlds])

    for target_tld <- target_tlds,
        b <- targets,
        entry <- brand_typo_keyword_for_brand(b, target_tld, kws) do
      entry
    end
  end

  defp brand_typo_keyword_for_brand(brand, tld, kws) do
    brand
    |> brand_typo_variants(tld)
    |> Stream.flat_map(fn typo ->
      Enum.flat_map(kws, fn kw ->
        [
          perm("#{typo}-#{kw}", tld, "BrandTypoKeyword"),
          perm("#{kw}-#{typo}", tld, "BrandTypoKeyword")
        ]
      end)
    end)
    |> Enum.take(@brand_typo_keyword_cap)
  end

  defp brand_typo_variants(brand, tld) do
    plural = if String.ends_with?(brand, "s"), do: [], else: [brand <> "s"]

    from_kinds =
      [
        omission(brand, tld),
        transposition(brand, tld),
        repetition(brand, tld),
        replacement(brand, tld),
        insertion(brand, tld),
        addition(brand, tld)
      ]
      |> Enum.flat_map(fn perms -> Enum.map(perms, &label_from_perm(&1, tld)) end)

    (plural ++ from_kinds)
    |> Enum.reject(&(&1 == "" or &1 == brand or invalid_label?(&1)))
    |> Enum.uniq()
  end

  # CollapsedSuffix: multi-part public suffix with dots removed (gov.il -> govil)
  # appended to the brand and priority/doc keywords on common target TLDs.
  defp collapsed_suffix(domain, tld, opts) do
    if String.contains?(tld, ".") do
      collapsed = String.replace(tld, ".", "")
      targets = [domain | alias_tokens(domain, opts)]

      kws =
        case Keyword.get(opts, :keywords) do
          list when is_list(list) -> active_keywords(opts)
          _ -> Enum.uniq(~w(doc document) ++ priority_with_extra_keywords(opts))
        end

      extra_tlds =
        case Keyword.get(opts, :keyword_tlds, :default) do
          list when is_list(list) -> normalize_tlds(list)
          _ -> []
        end

      out_tlds = Enum.uniq(@collapsed_suffix_tlds ++ extra_tlds)

      for target_tld <- out_tlds,
          b <- targets,
          entry <- [
            perm("#{b}-#{collapsed}", target_tld, "CollapsedSuffix")
            | Enum.map(kws, &perm("#{&1}-#{b}-#{collapsed}", target_tld, "CollapsedSuffix"))
          ] do
        entry
      end
    else
      []
    end
  end

  defp whole_script_cyrillic(chars, tld) do
    has_alpha? = Enum.any?(chars, &(&1 in ?a..?z))

    all_mappable? =
      Enum.all?(chars, fn
        c when c in ?a..?z -> Map.has_key?(@cyrillic_homoglyphs, c)
        c when c in ?0..?9 or c == ?- -> true
        _ -> false
      end)

    if has_alpha? and all_mappable? do
      chars
      |> Enum.reduce([[]], fn c, acc ->
        choices = Map.get(@cyrillic_homoglyphs, c, [c])

        for(prefix <- acc, g <- choices, do: [g | prefix])
        |> Enum.take(@cyrillic_whole_script_ceiling)
      end)
      |> Enum.map(&(&1 |> Enum.reverse() |> perm(tld, "Homoglyph")))
    else
      []
    end
  end
end
