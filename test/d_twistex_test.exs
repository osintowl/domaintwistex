defmodule DomainTwistex.PermutateTest do
  use ExUnit.Case, async: true

  alias DomainTwistex.Permutate

  describe "generate_permutations/1" do
    test "generates permutations for a simple domain" do
      results = Permutate.generate_permutations("test.com")

      assert is_list(results)
      assert length(results) > 0

      kinds = results |> Enum.map(& &1.kind) |> MapSet.new()
      assert MapSet.member?(kinds, "Addition")
      assert MapSet.member?(kinds, "Omission")
      assert MapSet.member?(kinds, "Tld")
      assert MapSet.member?(kinds, "Homoglyph")
      assert MapSet.member?(kinds, "SubdomainPrefix")
    end

    test "returns maps with fqdn, tld, and kind keys" do
      [first | _] = Permutate.generate_permutations("example.com")

      assert Map.has_key?(first, :fqdn)
      assert Map.has_key?(first, :tld)
      assert Map.has_key?(first, :kind)
    end

    test "never includes the original domain" do
      fqdns = "snowfly.com" |> Permutate.generate_permutations() |> Enum.map(& &1.fqdn)

      refute "snowfly.com" in fqdns
      assert "snowfly.net" in fqdns
    end

    test "does not produce invalid FQDNs" do
      results = Permutate.generate_permutations("test.com")

      for %{fqdn: fqdn} <- results, label <- String.split(fqdn, ".") do
        refute label == ""
        refute String.starts_with?(label, "-")
        refute String.ends_with?(label, "-")
        assert byte_size(label) <= 63

        if String.slice(label, 2, 2) == "--",
          do: assert(String.starts_with?(label, "xn--"))
      end
    end

    test "all fqdns are ASCII and Unicode permutations carry a :unicode key" do
      results = Permutate.generate_permutations("example.com", kinds: [:homoglyph])

      assert Enum.all?(results, &DomainTwistex.IDNA.ascii?(&1.fqdn))

      unicode = Enum.filter(results, &Map.has_key?(&1, :unicode))
      assert unicode != []

      for perm <- unicode do
        assert String.starts_with?(perm.fqdn, "xn--")
        refute DomainTwistex.IDNA.ascii?(perm.unicode)
      end
    end

    test "vowel_shuffle is opt-in" do
      default = Permutate.generate_permutations("google.com")
      with_shuffle = Permutate.generate_permutations("google.com", vowel_shuffle: true)

      refute Enum.any?(default, &(&1.kind == "VowelShuffle"))
      assert length(with_shuffle) > length(default)
    end

    test "vowel_shuffle is capped for vowel-heavy names" do
      shuffles =
        "automobile.com"
        |> Permutate.generate_permutations(kinds: [:vowel_shuffle])

      assert length(shuffles) <= 625
    end

    test "supports opts to enable faux_tld" do
      without_faux = Permutate.generate_permutations("test.com", faux_tld: false)
      with_faux = Permutate.generate_permutations("test.com", faux_tld: true)

      assert length(with_faux) > length(without_faux)
    end

    test "deduplicates by fqdn" do
      fqdns = "test.com" |> Permutate.generate_permutations() |> Enum.map(& &1.fqdn)

      assert fqdns == Enum.uniq(fqdns)
    end

    test "tlds option selects the TLD list" do
      common = Permutate.generate_permutations("test.com", kinds: [:tld])
      all = Permutate.generate_permutations("test.com", kinds: [:tld], tlds: :all)
      custom = Permutate.generate_permutations("test.com", kinds: [:tld], tlds: ["net", "org"])

      assert length(all) > length(common) * 10
      assert Enum.map(custom, & &1.fqdn) == ["test.net", "test.org"]
    end

    test "kinds accepts atoms and strings" do
      by_atom = Permutate.generate_permutations("test.com", kinds: [:omission])
      by_string = Permutate.generate_permutations("test.com", kinds: ["Omission"])

      assert by_atom == by_string
      assert Enum.all?(by_atom, &(&1.kind == "Omission"))
    end

    test "handles one- and two-character labels without crashing" do
      for domain <- ["a.com", "ab.com", "x.co.uk"] do
        assert [_ | _] = Permutate.generate_permutations(domain)
      end
    end

    test "normalizes case, URLs, and subdomains" do
      expected = Permutate.generate_permutations("example.com")

      assert Permutate.generate_permutations("Example.COM") == expected
      assert Permutate.generate_permutations("https://www.example.com/login") == expected
    end

    test "uses the public suffix for multi-part TLDs" do
      results = Permutate.generate_permutations("mail.example.co.uk", kinds: [:omission])

      assert "exmple.co.uk" in Enum.map(results, & &1.fqdn)
      assert Enum.all?(results, &(&1.tld == "co.uk"))
    end

    test "mapped replaces every occurrence, not just the first" do
      fqdns =
        "google.com" |> Permutate.generate_permutations(kinds: [:mapped]) |> Enum.map(& &1.fqdn)

      assert "g0ogle.com" in fqdns
      assert "go0gle.com" in fqdns
    end

    test "priv/keywords.txt is sorted, deduplicated, lowercase, and covers s-z and priority keywords" do
      lines =
        :code.priv_dir(:domaintwistex)
        |> Path.join("keywords.txt")
        |> File.read!()
        |> String.split("\n", trim: true)

      assert lines == Enum.uniq(lines)
      assert lines == Enum.sort(lines)
      assert Enum.all?(lines, &(&1 == String.downcase(&1)))
      assert Enum.any?(lines, &String.starts_with?(&1, "t"))
      assert Enum.any?(lines, &String.starts_with?(&1, "w"))
      assert Enum.any?(lines, &String.starts_with?(&1, "z"))
      assert MapSet.subset?(MapSet.new(Permutate.priority_keywords()), MapSet.new(lines))
    end

    test "default run generates recruiting, ShinyHunters SSO, and legal lures" do
      fqdns =
        "brand.com"
        |> Permutate.generate_permutations()
        |> MapSet.new(& &1.fqdn)

      for expected <- [
            "brandhires.com",
            "brandhiring.com",
            "brandcareers.com",
            "brandjobs.com",
            "brandrecruiting.com",
            "lifeatbrand.com",
            "brandinterviews.com",
            "brand-webinar.com",
            "brandsso.com",
            "brand-okta.com",
            "ticket-brand.com",
            "brandpasskey.com",
            "brandsupport.com",
            "brandportal.com",
            "brandauth.com",
            "legal-brand.com",
            "legaldept-brand.com",
            "brand-legal.com",
            "brand.legal",
            "brand.careers",
            "brand.claims",
            "brand.report"
          ] do
        assert MapSet.member?(fqdns, expected), "expected #{expected} in default permutations"
      end
    end

    test "supports custom :keywords and :extra_keywords options" do
      custom =
        "acme.com"
        |> Permutate.generate_permutations(
          kinds: [:keyword],
          keywords: ["alpha"],
          extra_keywords: ["Beta"]
        )
        |> Enum.map(& &1.fqdn)

      assert "acme-alpha.com" in custom
      assert "acmebeta.com" in custom
      refute "acmesso.com" in custom

      priority =
        "acme.com"
        |> Permutate.generate_permutations(kinds: [:keyword], keywords: :priority)

      legacy_priority =
        "acme.com"
        |> Permutate.generate_permutations(kinds: [:keyword], priority_keywords_only: true)

      assert priority == legacy_priority

      assert length(priority) <
               length(Permutate.generate_permutations("acme.com", kinds: [:keyword]))
    end

    test "aliases run through Keyword, Compound, and Hosted without typo noise" do
      perms =
        Permutate.generate_permutations("vertex.com", aliases: ["VRTX", "kmx.com"], hosted: true)

      fqdns = MapSet.new(perms, & &1.fqdn)

      assert MapSet.member?(fqdns, "legal-vrtx.com")
      assert MapSet.member?(fqdns, "vrtxhires.com")
      assert MapSet.member?(fqdns, "kmxclaims.com")
      assert MapSet.member?(fqdns, "myvrtxsso.com")
      assert MapSet.member?(fqdns, "connect-pages-vrtx.pages.dev")
      # Short tickers must not be fed into typo/omission/addition fuzzers
      refute MapSet.member?(fqdns, "vtx.com")
      refute MapSet.member?(fqdns, "vrtxa.com")
    end

    test "keyword_tlds covers non-.com fallback and explicit cross-TLD scopes" do
      non_com_default =
        "acme.io"
        |> Permutate.generate_permutations(kinds: [:keyword])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(non_com_default, "acmehires.io")
      assert MapSet.member?(non_com_default, "acmehires.com")
      assert MapSet.member?(non_com_default, "acmesso.com")

      non_com_disabled =
        "acme.io"
        |> Permutate.generate_permutations(kinds: [:keyword], keyword_tlds: [])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(non_com_disabled, "acmehires.io")
      refute MapSet.member?(non_com_disabled, "acmehires.com")

      explicit_priority =
        "acme.com"
        |> Permutate.generate_permutations(
          kinds: [:keyword],
          keyword_tlds: ["support", ".claims", "legal"],
          keyword_tlds_scope: :priority
        )
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(explicit_priority, "ticket-acme.support")
      assert MapSet.member?(explicit_priority, "acme-claims.claims")
      assert MapSet.member?(explicit_priority, "legal-acme.legal")
    end

    test "compound generates two-sided wrappers and respects compound: false" do
      compounds =
        "disney.com"
        |> Permutate.generate_permutations(kinds: [:compound])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(compounds, "mydisneysso.com")
      assert MapSet.member?(compounds, "my-disney-sso.com")
      assert MapSet.member?(compounds, "mydisneyinternal.com")
      assert MapSet.member?(compounds, "ondisneyzendesk.com")
      assert MapSet.member?(compounds, "disney-my-salesforce.com")
      assert MapSet.member?(compounds, "oktalogin-disney.com")
      assert MapSet.member?(compounds, "lifeatdisneycareers.com")

      without_compound = Permutate.generate_permutations("disney.com", compound: false)
      refute Enum.any?(without_compound, &(&1.kind == "Compound"))
    end

    test "watches one client label against known lure names" do
      perms = Permutate.generate_permutations("acme.com", kinds: [:subdomain_prefix])
      fqdns = MapSet.new(perms, & &1.fqdn)

      assert length(perms) < 120
      refute Enum.any?(fqdns, &String.match?(&1, ~r/\d{5}/))
      assert MapSet.member?(fqdns, "acme.getpasskey.com")
      assert MapSet.member?(fqdns, "acme.passkeyhelpdesk.com")
      assert MapSet.member?(fqdns, "acme.setupsso.com")
      assert MapSet.member?(fqdns, "acme.passkey-only.com")
      assert MapSet.member?(fqdns, "acme.acme-okta.com")
      assert MapSet.member?(fqdns, "acme.passkey-acme.com")
      assert MapSet.member?(fqdns, "acme.myacmesso.com")
      assert MapSet.member?(fqdns, "acme.com-mfa.icu")
      assert MapSet.member?(fqdns, "acme.com.getpasskey.org")
      assert MapSet.member?(fqdns, "acme.rsvpconnect-events.com")
      assert MapSet.member?(fqdns, "acme.addmypasskey.com")
      assert MapSet.member?(fqdns, "acme.mountmykey.com")
      assert MapSet.member?(fqdns, "it.acme.support")
      assert MapSet.member?(fqdns, "sso.acme.help")

      extra =
        "acme.com"
        |> Permutate.generate_permutations(
          kinds: [:subdomain_prefix],
          lure_roots: ["invite.example"]
        )
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(extra, "acme.invite.example")

      aliased =
        "fifththird.com"
        |> Permutate.generate_permutations(kinds: [:subdomain_prefix], aliases: ["53"])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(aliased, "53.getpasskey.com")
      refute MapSet.member?(aliased, "53a.com")

      without = Permutate.generate_permutations("acme.com", subdomain_prefix: false)
      refute Enum.any?(without, &(&1.kind == "SubdomainPrefix"))
    end

    test "fully hyphenates labels of three or four characters" do
      short =
        "dhl.com"
        |> Permutate.generate_permutations(kinds: [:hyphenation])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(short, "d-hl.com")
      assert MapSet.member?(short, "d-h-l.com")

      long =
        "example.com"
        |> Permutate.generate_permutations(kinds: [:hyphenation])
        |> MapSet.new(& &1.fqdn)

      refute MapSet.member?(long, "e-x-a-m-p-l-e.com")
    end

    test "priority keywords cover bank-alert prefixes and ms365" do
      fqdns =
        "valley.com"
        |> Permutate.generate_permutations(kinds: [:keyword], keywords: :priority)
        |> MapSet.new(& &1.fqdn)

      for expected <- [
            "authorize-valley.com",
            "disable-valley.com",
            "cancel-valley.com",
            "commercial-valley.com",
            "valley-cybermonday.com",
            "valleyms365.com"
          ] do
        assert MapSet.member?(fqdns, expected), "expected #{expected}"
      end
    end

    test "full keyword list covers courier, seasonal, and exact hyphenated lures" do
      fqdns =
        "fedex.com"
        |> Permutate.generate_permutations(kinds: [:keyword])
        |> MapSet.new(& &1.fqdn)

      for expected <- [
            "fedex-express.com",
            "fedex-outage.com",
            "fedex-rollback.com",
            "fedex-singlesday.com",
            "fedex-live-support.com",
            "help-desk-fedex.com",
            "fedex-primaryset.com"
          ] do
        assert MapSet.member?(fqdns, expected), "expected #{expected}"
      end

      assert "guide" in Permutate.common_tlds()
    end

    test "a Polish client domain gets the pl pack without merging it globally" do
      watched =
        "allegro.pl"
        |> Permutate.generate_permutations(
          kinds: [:keyword, :subdomain_prefix],
          keywords: :priority
        )
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(watched, "allegro-oferta.pl")
      assert MapSet.member?(watched, "oferta-allegro.pl")
      assert MapSet.member?(watched, "allegro.oferta.sbs")
      assert MapSet.member?(watched, "allegro.e-zamowienia.sbs")
      assert MapSet.member?(watched, "allegro.pl-mfa.sbs")
      refute Enum.any?(watched, &String.match?(&1, ~r/allegro\.pl-\d{5}/))

      custom =
        "allegro.pl"
        |> Permutate.generate_permutations(kinds: [:keyword], keywords: ["alpha"])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(custom, "allegro-alpha.pl")
      refute MapSet.member?(custom, "allegro-oferta.pl")

      disabled =
        "allegro.pl"
        |> Permutate.generate_permutations(kinds: [:keyword], keywords: :priority, locale: false)
        |> MapSet.new(& &1.fqdn)

      refute MapSet.member?(disabled, "allegro-oferta.pl")

      forced =
        "acme.com"
        |> Permutate.generate_permutations(kinds: [:subdomain_prefix], locale: "pl")
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(forced, "acme.oferta.cfd")
      refute "oferta" in Permutate.keywords()

      lines =
        :domaintwistex
        |> :code.priv_dir()
        |> Path.join("keywords/pl.txt")
        |> File.read!()
        |> String.split("\n", trim: true)

      assert lines == Enum.sort(lines)
      assert lines == Permutate.locale_keywords()["pl"]

      assert_raise ArgumentError, ~r/unknown :locale/, fn ->
        Permutate.generate_permutations("acme.com", locale: "zz")
      end
    end

    test "homoglyph includes Latin hooks and Cyrillic lookalikes, and respects cyrillic: false" do
      okta = Permutate.generate_permutations("okta.com", kinds: [:homoglyph])
      okta_unicode = MapSet.new(okta, &Map.get(&1, :unicode, &1.fqdn))
      assert MapSet.member?(okta_unicode, "oƙta.com")

      apple = Permutate.generate_permutations("apple.com", kinds: [:homoglyph])
      apple_unicode = MapSet.new(apple, &Map.get(&1, :unicode, &1.fqdn))
      assert MapSet.member?(apple_unicode, "аррӏө.com")

      latin_only =
        Permutate.generate_permutations("apple.com", kinds: [:homoglyph], cyrillic: false)

      refute Enum.any?(latin_only, fn p ->
               u = Map.get(p, :unicode, p.fqdn)
               Enum.any?(String.to_charlist(u), &(&1 in 0x0400..0x052F))
             end)

      # Long Cyrillic-mappable labels remain bounded
      long_label = String.duplicate("e", 30) <> ".com"
      assert length(Permutate.generate_permutations(long_label, kinds: [:homoglyph])) < 1_000
    end

    test "hosted is opt-in and supports custom PaaS suffixes" do
      default = Permutate.generate_permutations("acme.com")
      refute Enum.any?(default, &(&1.kind == "Hosted"))

      hosted =
        Permutate.generate_permutations("acme.com",
          hosted: true,
          hosted_suffixes: ["pages.dev", ".workers.dev"]
        )
        |> Enum.filter(&(&1.kind == "Hosted"))

      fqdns = MapSet.new(hosted, & &1.fqdn)
      assert MapSet.member?(fqdns, "acme.pages.dev")
      assert MapSet.member?(fqdns, "connect-pages-acme.pages.dev")
      assert MapSet.member?(fqdns, "acme-hires.pages.dev")
      assert MapSet.member?(fqdns, "connect-pages-acme.workers.dev")

      assert Enum.any?(
               hosted,
               &(&1.fqdn == "connect-pages-acme.pages.dev" and &1.tld == "pages.dev")
             )
    end

    test "december pattern backlog: keywords, suffixes, years, typos, numerals, and reorder" do
      fqdns =
        "asics.com"
        |> Permutate.generate_permutations(kinds: [:keyword])
        |> MapSet.new(& &1.fqdn)

      for expected <- [
            "asics-rsvp.com",
            "asics-tolls.com",
            "asics-billpay.com",
            "asics-christmas.com",
            "asics-giveaway.com",
            "invitation-asics.com",
            "asics-ai.com",
            "ai-asics.com",
            "asics-bf.com",
            "asicspl.com",
            "asics-de.com",
            "asicssoutlet.com"
          ] do
        assert MapSet.member?(fqdns, expected), "expected #{expected}"
      end

      refute MapSet.member?(fqdns, "asicsai.com")
      refute MapSet.member?(fqdns, "asicsbf.com")
      refute "ai" in Permutate.keywords()

      assert "us.com" in Permutate.common_tlds()
      assert "it.com" in Permutate.common_tlds()
      assert "cn.com" in Permutate.pseudo_tlds()
      refute "cn.com" in Permutate.common_tlds()

      tlds =
        "acme.com"
        |> Permutate.generate_permutations(kinds: [:tld], tlds: :pseudo)
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(tlds, "acme.us.com")
      assert MapSet.member?(tlds, "acme.cn.com")

      compounds =
        "ibm.com"
        |> Permutate.generate_permutations(kinds: [:compound])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(compounds, "workforibm.com")
      assert MapSet.member?(compounds, "auth-ibmcareers.com")

      year = Date.utc_today().year

      years =
        "homedepot.com"
        |> Permutate.generate_permutations(kinds: [:keyword], keywords: ["alpha"], years: true)
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(years, "#{year}-christmas-homedepot.com")
      assert MapSet.member?(years, "#{year + 1}-login-homedepot.com")

      typos =
        "acme.com"
        |> Permutate.generate_permutations(
          kinds: [:keyword],
          keywords: ["alpha"],
          keyword_typos: true
        )
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(typos, "acmelgoin.com")
      assert MapSet.member?(typos, "acme-alpha.com")

      numerals =
        "gta6.com"
        |> Permutate.generate_permutations(kinds: [:numeral_swap], spelled_numbers: true)
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(numerals, "gtavi.com")
      assert MapSet.member?(numerals, "gtasix.com")

      back =
        "gtavi.com"
        |> Permutate.generate_permutations(kinds: [:numeral_swap])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(back, "gta6.com")

      refute Enum.any?(Permutate.generate_permutations("gta6.com"), &(&1.kind == "NumeralSwap"))

      reordered =
        "jerseymikes.com"
        |> Permutate.generate_permutations(
          kinds: [:token_reorder],
          reorder_parts: ["jersey", "mikes"]
        )
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(reordered, "mikesjersey.com")
      assert MapSet.member?(reordered, "mikes-jersey.com")
      refute MapSet.member?(reordered, "jerseymikes.com")

      depth =
        "asics.com"
        |> Permutate.generate_permutations(kinds: [:omission], typo_depth: 2)
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(depth, "sics.com")

      assert Enum.any?(depth, fn fqdn ->
               label = String.trim_trailing(fqdn, ".com")
               String.length(label) == 3
             end)

      spanish =
        "tienda.es"
        |> Permutate.generate_permutations(kinds: [:keyword], keywords: :priority)
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(spanish, "tienda-encuesta.es")
      refute "encuesta" in Permutate.keywords()
    end

    test "crypto keyword pack stays opt-in and feeds Keyword and Hosted" do
      lines =
        :domaintwistex
        |> :code.priv_dir()
        |> Path.join("keywords/crypto.txt")
        |> File.read!()
        |> String.split("\n", trim: true)

      assert lines == Enum.uniq(lines)
      assert lines == Enum.sort(lines)
      assert Enum.all?(lines, &(&1 == String.downcase(&1)))
      assert lines == Permutate.keyword_packs()["crypto"]

      for word <- ~w(datavote governance stake staking vote votedata votehub votes voting) do
        assert word in lines
        refute word in Permutate.keywords()
      end

      default_fqdns =
        "yutori.xyz"
        |> Permutate.generate_permutations(kinds: [:keyword])
        |> MapSet.new(& &1.fqdn)

      refute MapSet.member?(default_fqdns, "vote-yutori.xyz")

      apex_fqdns =
        "vision.com"
        |> Permutate.generate_permutations(
          kinds: [:keyword],
          keyword_packs: [:crypto],
          keyword_tlds: ["icu", "xyz"],
          keyword_tlds_scope: :priority
        )
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(apex_fqdns, "vote-vision.icu")
      assert MapSet.member?(apex_fqdns, "vision-vote.icu")
      assert MapSet.member?(apex_fqdns, "vote-vision.xyz")

      hosted_fqdns =
        "midnight.network"
        |> Permutate.generate_permutations(
          kinds: [:hosted],
          hosted: true,
          keyword_packs: [:crypto],
          aliases: ["night", "jump"]
        )
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(hosted_fqdns, "midnight-vote.pages.dev")
      assert MapSet.member?(hosted_fqdns, "vote-midnight.pages.dev")
      assert MapSet.member?(hosted_fqdns, "night-vote.pages.dev")
      assert MapSet.member?(hosted_fqdns, "jump-votedata.pages.dev")
      assert MapSet.member?(hosted_fqdns, "midnight-datavote.pages.dev")

      plain_hosted =
        "frax.finance"
        |> Permutate.generate_permutations(kinds: [:hosted], hosted: true)
        |> MapSet.new(& &1.fqdn)

      refute MapSet.member?(plain_hosted, "vote-frax.pages.dev")
    end

    test "numeric_affix is opt-in, bounded, and covers crypto governance drainer patterns" do
      refute Enum.any?(
               Permutate.generate_permutations("gauntlet.xyz"),
               &(&1.kind == "NumericAffix")
             )

      crypto_hosted =
        Permutate.generate_permutations("gauntlet.xyz",
          kinds: [:numeric_affix],
          keywords: [],
          keyword_packs: [:crypto],
          hosted: true,
          aliases: ["predict", "lighter", "graph"]
        )

      fqdns = MapSet.new(crypto_hosted, & &1.fqdn)

      assert MapSet.member?(fqdns, "1-vote-gauntlet.pages.dev")
      assert MapSet.member?(fqdns, "31-vote-predict.pages.dev")
      assert MapSet.member?(fqdns, "votes-lighter1.pages.dev")
      assert MapSet.member?(fqdns, "graph-votehub33.pages.dev")
      assert MapSet.member?(fqdns, "1-vote-gauntlet.xyz")
      assert MapSet.member?(fqdns, "graph-votehub-33.pages.dev")
      # Unhyphenated leading digits are omitted to keep noise bounded
      refute MapSet.member?(fqdns, "1vote-gauntlet.pages.dev")

      # Single-target, single-TLD crypto-only run is 9 keywords * 99 counters * 6 forms
      tight =
        Permutate.generate_permutations("gauntlet.xyz",
          kinds: [:numeric_affix],
          keywords: [],
          keyword_packs: [:crypto]
        )

      assert length(tight) == 9 * 99 * 6

      # Default :keywords caps NumericAffix to priority keywords + active packs (not all 900+ words)
      capped =
        Permutate.generate_permutations("gauntlet.xyz",
          kinds: [:numeric_affix],
          keyword_packs: [:crypto]
        )

      expected_kw_count =
        (Permutate.priority_keywords() ++ Permutate.keyword_packs()["crypto"])
        |> Enum.uniq()
        |> length()

      assert length(capped) == expected_kw_count * 99 * 6
    end

    test "cloud keyword pack stays opt-in and covers cloud/hosting infrastructure lures" do
      lines =
        :domaintwistex
        |> :code.priv_dir()
        |> Path.join("keywords/cloud.txt")
        |> File.read!()
        |> String.split("\n", trim: true)

      assert lines == Enum.uniq(lines)
      assert lines == Enum.sort(lines)
      assert Enum.all?(lines, &(&1 == String.downcase(&1)))
      assert lines == Permutate.keyword_packs()["cloud"]

      for word <- ~w(
            cloudinfra cloudplatform cloudresources compute computeservices
            hosting infra resources serverinfra servers virtualcompute
            virtualservers vps vpshosting
          ) do
        assert word in lines
        refute word in Permutate.keywords()
      end

      default_fqdns =
        "microsoft.com"
        |> Permutate.generate_permutations(kinds: [:keyword])
        |> MapSet.new(& &1.fqdn)

      refute MapSet.member?(default_fqdns, "microsoft-vpshosting.com")
      refute MapSet.member?(default_fqdns, "microsoft-cloudinfra.com")

      cloud_fqdns =
        "microsoft.com"
        |> Permutate.generate_permutations(kinds: [:keyword], keyword_packs: [:cloud])
        |> MapSet.new(& &1.fqdn)

      for expected <- [
            "microsoft-vpshosting.com",
            "microsoft-cloudinfra.com",
            "microsoft-serverinfra.com",
            "microsoft-computeservices.com",
            "microsoft-virtualcompute.com",
            "microsoft-cloudresources.com",
            "microsoft-virtualservers.com",
            "microsoft-cloudplatform.com"
          ] do
        assert MapSet.member?(cloud_fqdns, expected), "expected #{expected}"
      end
    end

    test "products option emits bounded two-token brand+product+keyword stacks" do
      perms =
        Permutate.generate_permutations("microsoft.com",
          kinds: [:keyword],
          keywords: [],
          products: ["teams", "iis"]
        )

      fqdns = MapSet.new(perms, & &1.fqdn)

      assert length(perms) == 2 * 14
      assert MapSet.member?(fqdns, "microsoft-teams-online.com")
      assert MapSet.member?(fqdns, "microsoft-teams-web.com")
      assert MapSet.member?(fqdns, "microsoft-webteams.com")
      assert MapSet.member?(fqdns, "microsoft-web-teams.com")
      assert MapSet.member?(fqdns, "microsoft-teams-login.com")
      assert MapSet.member?(fqdns, "microsoft-teams-app.com")
      assert MapSet.member?(fqdns, "microsoft-teams.com")
      assert MapSet.member?(fqdns, "microsoftteamshelpdesk.com")
      assert MapSet.member?(fqdns, "microsoft-iis.com")
      # Three-letter products are kept hyphen-delimited rather than glued to the brand
      refute MapSet.member?(fqdns, "microsoftiis.com")

      default_fqdns =
        "microsoft.com"
        |> Permutate.generate_permutations(kinds: [:keyword])
        |> MapSet.new(& &1.fqdn)

      refute MapSet.member?(default_fqdns, "microsoft-teams-online.com")
    end

    test "SubdomainPrefix includes mail-verification carrier apexes and exposes lure_registrations/0" do
      for pair <- [
            {"mail-verify-center", "com"},
            {"verify-center", "com"},
            {"verifycenter", "com"},
            {"mailverify", "com"}
          ] do
        assert pair in Permutate.lure_registrations()
      end

      nab =
        "nab.com.au"
        |> Permutate.generate_permutations(kinds: [:subdomain_prefix])
        |> MapSet.new(& &1.fqdn)

      zalando =
        "zalando.de"
        |> Permutate.generate_permutations(kinds: [:subdomain_prefix])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(nab, "nab.mail-verify-center.com")
      assert MapSet.member?(nab, "nab.verify-center.com")
      assert MapSet.member?(nab, "nab.verifycenter.com")
      assert MapSet.member?(nab, "nab.mailverify.com")
      assert MapSet.member?(zalando, "zalando.mail-verify-center.com")
    end

    test "v1.6.0 pseudo-TLDs, keywords, compounds, hosted defaults, and SubdomainPrefix carriers" do
      for suffix <- ~w(co.com gr.com us.org) do
        assert suffix in Permutate.common_tlds()
        assert suffix in Permutate.pseudo_tlds()
      end

      tlds =
        "lastpass.com"
        |> Permutate.generate_permutations(kinds: [:tld])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(tlds, "lastpass.co.com")
      assert MapSet.member?(tlds, "lastpass.gr.com")
      assert MapSet.member?(tlds, "lastpass.us.org")

      keywords =
        "claude.com"
        |> Permutate.generate_permutations(kinds: [:keyword])
        |> MapSet.new(& &1.fqdn)

      for expected <- [
            "claude-install.com",
            "install-claude.com",
            "claude-download.com",
            "claude-installer.com",
            "use-claude.com",
            "claude-helper.com",
            "claude-securecase.com",
            "claude-caseportal.com",
            "claude-depositsecure.com",
            "claude-insuredgate.com",
            "claude-confirms.com",
            "claude-secured.com",
            "claude-infos.com",
            "claude-webdetails.com",
            "claude-infopage.com",
            "claude-document.com",
            "claude-documents.com",
            "claude-passkeycare.com"
          ] do
        assert MapSet.member?(keywords, expected), "expected #{expected}"
      end

      # `use` is hyphen-prefix-only and excluded from priv/keywords.txt
      refute MapSet.member?(keywords, "useclaude.com")
      refute MapSet.member?(keywords, "claude-use.com")
      refute "use" in Permutate.keywords()
      refute "moible" in Permutate.keywords()
      refute "offical" in Permutate.keywords()

      compounds =
        "barclays.com"
        |> Permutate.generate_permutations(kinds: [:compound])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(compounds, "barclayshelpdeskchat.com")
      assert MapSet.member?(compounds, "onlinehelpdeskbarclays.com")

      sub_google =
        "google.com"
        |> Permutate.generate_permutations(kinds: [:subdomain_prefix])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(sub_google, "com-google.com")
      assert MapSet.member?(sub_google, "com-google1.com")
      assert MapSet.member?(sub_google, "com-google.icu")
      assert MapSet.member?(sub_google, "google.com-gift-cards.com")

      sub_chase =
        "chase.com"
        |> Permutate.generate_permutations(kinds: [:subdomain_prefix])
        |> MapSet.new(& &1.fqdn)

      for {label, tld} <- [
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
          ] do
        assert {label, tld} in Permutate.lure_registrations()
        assert MapSet.member?(sub_chase, "chase.#{label}.#{tld}")
      end

      assert Permutate.hosted_suffixes() == ["pages.dev", "vercel.app", "netlify.app"]

      hosted_fqdns =
        "acme.com"
        |> Permutate.generate_permutations(kinds: [:hosted], hosted: true)
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(hosted_fqdns, "acme-login.pages.dev")
      assert MapSet.member?(hosted_fqdns, "acme-login.vercel.app")
      assert MapSet.member?(hosted_fqdns, "acme-verify.netlify.app")
    end

    test "travel and dev keyword packs stay opt-in and feed Keyword and Hosted" do
      for {pack, expected_words} <- [
            {"travel",
             ~w(arrival booking checkin guest guestdetails guests prearrival precheckin preconfirm reserv reservation reservations stay stays)},
            {"dev", ~w(cli desktop labs)}
          ] do
        lines =
          :domaintwistex
          |> :code.priv_dir()
          |> Path.join("keywords/#{pack}.txt")
          |> File.read!()
          |> String.split("\n", trim: true)

        assert lines == Enum.uniq(lines)
        assert lines == Enum.sort(lines)
        assert Enum.all?(lines, &(&1 == String.downcase(&1)))
        assert lines == Permutate.keyword_packs()[pack]

        for word <- expected_words do
          assert word in lines
          refute word in Permutate.keywords()
        end
      end

      default_fqdns =
        "hostelworld.com"
        |> Permutate.generate_permutations(kinds: [:keyword])
        |> MapSet.new(& &1.fqdn)

      refute MapSet.member?(default_fqdns, "guest-hostelworld.com")
      refute MapSet.member?(default_fqdns, "hostelworld-cli.com")

      travel_fqdns =
        "hostelworld.com"
        |> Permutate.generate_permutations(kinds: [:keyword], keyword_packs: [:travel])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(travel_fqdns, "guest-hostelworld.com")
      assert MapSet.member?(travel_fqdns, "hostelworld-reservations.com")
      assert MapSet.member?(travel_fqdns, "hostelworld-guestdetails.com")

      dev_fqdns =
        "openclaw.com"
        |> Permutate.generate_permutations(kinds: [:keyword], keyword_packs: [:dev])
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(dev_fqdns, "openclaw-cli.com")
      assert MapSet.member?(dev_fqdns, "openclaw-desktop.com")
      assert MapSet.member?(dev_fqdns, "openclaw-labs.com")
    end

    test "BrandTypoKeyword is opt-in, enforces minimum length, and bounds output" do
      refute Enum.any?(
               Permutate.generate_permutations("hostelworld.com"),
               &(&1.kind == "BrandTypoKeyword")
             )

      # Short labels (< 6 chars) are skipped to avoid noisy dictionary collisions
      assert Permutate.generate_permutations("aeon.com",
               kinds: [:brand_typo_keyword],
               brand_typo_keywords: true
             ) == []

      focused =
        Permutate.generate_permutations("hostelworld.com",
          kinds: [:brand_typo_keyword],
          keywords: ["info", "confirms"],
          keyword_packs: [:travel]
        )

      fqdns = MapSet.new(focused, & &1.fqdn)
      assert MapSet.member?(fqdns, "hostelworlds-info.com")
      assert MapSet.member?(fqdns, "hostelworlds-reservations.com")
      assert MapSet.member?(fqdns, "hostelword-confirms.com")
      assert MapSet.member?(fqdns, "hostlworld-guestdetails.com")
      assert MapSet.member?(fqdns, "hostleworld-confirms.com")
      assert MapSet.member?(fqdns, "info-hostelsworld.com")
      assert Enum.all?(focused, &(&1.kind == "BrandTypoKeyword"))

      # Default priority run is capped per target+TLD
      bounded =
        Permutate.generate_permutations("hostelworld.com",
          kinds: [:brand_typo_keyword],
          keyword_packs: [:travel]
        )

      assert length(bounded) <= 10_000
      assert "hostelworlds-reservations.com" in Enum.map(bounded, & &1.fqdn)
    end

    test "CollapsedSuffix is opt-in and only applies to multi-part public suffixes" do
      refute Enum.any?(
               Permutate.generate_permutations("taxes.gov.il"),
               &(&1.kind == "CollapsedSuffix")
             )

      assert Permutate.generate_permutations("example.com",
               kinds: [:collapsed_suffix],
               collapsed_suffix: true
             ) == []

      govil =
        Permutate.generate_permutations("taxes.gov.il",
          kinds: [:collapsed_suffix],
          collapsed_suffix: true
        )

      govil_fqdns = MapSet.new(govil, & &1.fqdn)
      assert MapSet.member?(govil_fqdns, "taxes-govil.com")
      assert MapSet.member?(govil_fqdns, "taxes-govil.org")
      assert MapSet.member?(govil_fqdns, "taxes-govil.online")
      assert MapSet.member?(govil_fqdns, "doc-taxes-govil.org")
      assert MapSet.member?(govil_fqdns, "document-taxes-govil.com")
      assert MapSet.member?(govil_fqdns, "login-taxes-govil.com")
      assert Enum.all?(govil, &(&1.kind == "CollapsedSuffix"))

      couk =
        Permutate.generate_permutations("example.co.uk",
          kinds: [:collapsed_suffix],
          keywords: []
        )
        |> MapSet.new(& &1.fqdn)

      assert MapSet.member?(couk, "example-couk.com")
      assert MapSet.member?(couk, "example-couk.org")
      assert MapSet.member?(couk, "example-couk.online")
    end

    test "rejects malformed permutation options" do
      assert_raise ArgumentError, fn ->
        Permutate.generate_permutations("test.com", keywords: :bogus)
      end

      assert_raise ArgumentError, fn ->
        Permutate.generate_permutations("test.com", keyword_tlds_scope: :bogus)
      end

      assert_raise ArgumentError, fn ->
        Permutate.generate_permutations("test.com", typo_depth: 3)
      end

      assert_raise ArgumentError, fn ->
        Permutate.generate_permutations("test.com", tlds: :bogus)
      end

      assert_raise ArgumentError, ~r/unknown :keyword_packs entry/, fn ->
        Permutate.generate_permutations("test.com", keyword_packs: [:bogus])
      end

      assert_raise ArgumentError, fn ->
        Permutate.generate_permutations("test.com", keyword_packs: :crypto)
      end

      assert_raise ArgumentError, fn ->
        Permutate.generate_permutations("test.com", products: "teams")
      end

      assert_raise ArgumentError, fn ->
        Permutate.generate_permutations("test.com", numeric_affix: "yes")
      end

      assert_raise ArgumentError, fn ->
        Permutate.generate_permutations("test.com", brand_typo_keywords: "yes")
      end

      assert_raise ArgumentError, fn ->
        Permutate.generate_permutations("test.com", collapsed_suffix: "yes")
      end
    end
  end
end
