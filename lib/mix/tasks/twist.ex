defmodule Mix.Tasks.Twist do
  @moduledoc """
  Run DomainTwistex domain permutation scanner.

  ## Usage

      mix twist [options] <domain>

  ## Options

      -h, --help              Show this help message
      -c, --concurrency NUM   Concurrent enrichments (default: max(CPU * 4, 16))
      --dns-concurrency NUM   Concurrent DNS existence probes (default: 200, capped at 40 per resolver)
      -t, --timeout MS        Enrichment budget per domain in ms (default: 15000)
      --dns-timeout MS        Timeout per DNS query in ms (default: 5000)
      -n, --nameserver IP     Resolver to use (repeatable). Default: 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.10
      --system-dns            Use the system resolver instead of the public pool
      --no-whois              Skip WHOIS/RDAP lookups (faster; on by default)
      --mx-only               Only show domains with MX records
      --priority-keywords     Use only high-priority phishing keywords (faster)
      --extra-keywords LIST   Comma-separated extra keywords to append
      --keyword-packs LIST    Comma-separated vertical keyword packs (e.g. crypto,cloud,travel,dev)
      --products LIST         Comma-separated sub-product names (e.g. teams,outlook,azure)
      --keywords-file FILE    Newline-separated custom keyword list file
      --aliases LIST          Comma-separated brand tickers/short names (e.g. vrtx,kmx)
      --keyword-tlds LIST     Extra TLDs for keyword permutations (e.g. com,support,claims,legal)
      --keyword-tlds-priority Use priority keywords only on --keyword-tlds
      --no-compound           Skip two-sided Compound permutations (on by default)
      --no-subdomain-prefix   Skip client-label lure names (on by default)
      --locale CODE           Locale keyword pack: auto, false/none, or pack code (pl, es, fr, it, de; default: auto)
      --no-cyrillic           Skip Cyrillic homoglyphs (on by default)
      --hosted                Include Hosted PaaS subdomain candidates (off by default)
      --hosted-suffixes LIST  Comma-separated PaaS suffixes (default: pages.dev,vercel.app,netlify.app)
      --lure-roots LIST       Extra lure registrations (label.tld or label|tld)
      --years                 Prefix priority keywords with this year and the next
      --keyword-typos         Join typos of priority keywords onto the brand
      --numeral-swap          Swap edge digits with Roman numerals
      --spelled-numbers       Also swap edge digits with English number words
      --token-reorder         Reorder hyphenated labels or --reorder-parts
      --reorder-parts LIST    Brand tokens to reorder (e.g. jersey,mikes)
      --typo-depth N          1 (default) or 2 for a second omission/repetition/replacement
      --numeric-affix         Append or prepend 1-99 counters to keyword+brand pairs
      --brand-typo-keywords   Pair one-edit brand typos with hyphenated keywords (brands of 6+ chars)
      --collapsed-suffix      Collapse multi-part public suffixes into label (e.g. gov.il -> govil)
      --pseudo-tlds           Add the private-suffix class (us.com, it.com, ...) to TLD swaps
      --all-tlds              Use the full public suffix list for TLD swaps (~7K)
      --faux-tld              Include FauxTld permutations
      --vowel-shuffle         Include VowelShuffle permutations
      -k, --kinds LIST        Only these kinds, comma-separated (e.g. homoglyph,bitsquatting)
      -f, --format FORMAT     Output format: table, json, csv (default: table)
      -o, --output FILE       Write results to file

  ## Examples

      mix twist example.com
      mix twist -c 100 --no-whois example.com
      mix twist -n 1.1.1.1 -n 8.8.8.8 example.com
      mix twist --system-dns example.com
      mix twist --format json -o results.json example.com
      mix twist --mx-only --priority-keywords example.com
      mix twist -k homoglyph,bitsquatting example.com
      mix twist --keyword-packs crypto --hosted --numeric-affix --aliases graph thegraph.com
      mix twist --keyword-packs cloud --products teams,outlook,azure microsoft.com
      mix twist --pseudo-tlds --locale false example.pl

  """

  use Mix.Task

  @shortdoc "Scan domain permutations for typosquatting detection"

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, args, invalid} =
      OptionParser.parse(args,
        strict: [
          help: :boolean,
          concurrency: :integer,
          dns_concurrency: :integer,
          timeout: :integer,
          dns_timeout: :integer,
          nameserver: :keep,
          system_dns: :boolean,
          whois: :boolean,
          format: :string,
          output: :string,
          mx_only: :boolean,
          priority_keywords: :boolean,
          extra_keywords: :string,
          keyword_packs: :string,
          products: :string,
          keywords_file: :string,
          aliases: :string,
          keyword_tlds: :string,
          keyword_tlds_priority: :boolean,
          compound: :boolean,
          subdomain_prefix: :boolean,
          locale: :string,
          cyrillic: :boolean,
          hosted: :boolean,
          hosted_suffixes: :string,
          lure_roots: :string,
          years: :boolean,
          keyword_typos: :boolean,
          numeral_swap: :boolean,
          spelled_numbers: :boolean,
          token_reorder: :boolean,
          reorder_parts: :string,
          typo_depth: :integer,
          numeric_affix: :boolean,
          brand_typo_keywords: :boolean,
          collapsed_suffix: :boolean,
          pseudo_tlds: :boolean,
          all_tlds: :boolean,
          faux_tld: :boolean,
          vowel_shuffle: :boolean,
          kinds: :string
        ],
        aliases: [
          h: :help,
          c: :concurrency,
          t: :timeout,
          n: :nameserver,
          k: :kinds,
          o: :output,
          f: :format
        ]
      )

    cond do
      Keyword.get(opts, :help, false) ->
        Mix.shell().info(@moduledoc)

      invalid != [] ->
        Mix.shell().error("Invalid options: #{Enum.map_join(invalid, ", ", &elem(&1, 0))}\n")
        Mix.shell().info(@moduledoc)

      args == [] ->
        Mix.shell().error("Error: No domain specified\n")
        Mix.shell().info(@moduledoc)

      true ->
        run_scan(opts, hd(args))
    end
  end

  defp run_scan(opts, domain) do
    defaults = DomainTwistex.Twist.default_opts()
    format = Keyword.get(opts, :format, "table")
    output_file = Keyword.get(opts, :output)
    mx_only = Keyword.get(opts, :mx_only, false)
    nameservers = Keyword.get_values(opts, :nameserver)
    system_dns = Keyword.get(opts, :system_dns, false)

    scan_opts =
      [
        max_concurrency: Keyword.get(opts, :concurrency, defaults[:max_concurrency]),
        dns_concurrency: Keyword.get(opts, :dns_concurrency, defaults[:dns_concurrency]),
        timeout: Keyword.get(opts, :timeout, defaults[:timeout]),
        dns_timeout: Keyword.get(opts, :dns_timeout, defaults[:dns_timeout]),
        whois: Keyword.get(opts, :whois, defaults[:whois]),
        keywords: parse_keywords_opt(opts),
        priority_keywords_only: Keyword.get(opts, :priority_keywords, false),
        extra_keywords: parse_csv_opt(Keyword.get(opts, :extra_keywords)) || [],
        keyword_packs: parse_csv_opt(Keyword.get(opts, :keyword_packs)) || [],
        products: parse_csv_opt(Keyword.get(opts, :products)) || [],
        aliases: parse_csv_opt(Keyword.get(opts, :aliases)) || [],
        keyword_tlds: parse_csv_opt(Keyword.get(opts, :keyword_tlds)) || :default,
        keyword_tlds_scope:
          if(Keyword.get(opts, :keyword_tlds_priority, false), do: :priority, else: :active),
        compound: Keyword.get(opts, :compound, defaults[:compound]),
        subdomain_prefix: Keyword.get(opts, :subdomain_prefix, defaults[:subdomain_prefix]),
        locale: parse_locale_opt(Keyword.get(opts, :locale, defaults[:locale])),
        cyrillic: Keyword.get(opts, :cyrillic, defaults[:cyrillic]),
        hosted: Keyword.get(opts, :hosted, defaults[:hosted]),
        hosted_suffixes:
          parse_csv_opt(Keyword.get(opts, :hosted_suffixes)) || defaults[:hosted_suffixes],
        lure_roots: parse_csv_opt(Keyword.get(opts, :lure_roots)) || [],
        years: Keyword.get(opts, :years, false),
        keyword_typos: Keyword.get(opts, :keyword_typos, false),
        numeral_swap:
          Keyword.get(opts, :numeral_swap, false) or Keyword.get(opts, :spelled_numbers, false),
        spelled_numbers: Keyword.get(opts, :spelled_numbers, false),
        token_reorder:
          Keyword.get(opts, :token_reorder, false) or
            (parse_csv_opt(Keyword.get(opts, :reorder_parts)) || []) != [],
        reorder_parts: parse_csv_opt(Keyword.get(opts, :reorder_parts)) || [],
        typo_depth: Keyword.get(opts, :typo_depth, 1),
        numeric_affix: Keyword.get(opts, :numeric_affix, false),
        brand_typo_keywords: Keyword.get(opts, :brand_typo_keywords, false),
        collapsed_suffix: Keyword.get(opts, :collapsed_suffix, false),
        tlds: tld_choice(opts),
        faux_tld: Keyword.get(opts, :faux_tld, false),
        vowel_shuffle: Keyword.get(opts, :vowel_shuffle, false),
        kinds: parse_kinds(Keyword.get(opts, :kinds))
      ]

    scan_opts =
      cond do
        nameservers != [] -> Keyword.put(scan_opts, :nameservers, nameservers)
        system_dns -> Keyword.put(scan_opts, :nameservers, nil)
        true -> scan_opts
      end

    resolvers =
      case Keyword.get(scan_opts, :nameservers, :default) do
        :default -> Enum.join(DomainTwistex.DNS.public_nameservers(), ", ")
        nil -> "system"
        list -> Enum.join(list, ", ")
      end

    IO.puts("\n#{IO.ANSI.cyan()}DomainTwistex Scanner#{IO.ANSI.reset()}")
    IO.puts(String.duplicate("=", 50))
    IO.puts("Target: #{IO.ANSI.green()}#{domain}#{IO.ANSI.reset()}")

    IO.puts(
      "Concurrency: #{scan_opts[:max_concurrency]} (DNS: #{DomainTwistex.Twist.dns_probe_concurrency(scan_opts)})"
    )

    IO.puts("Timeout: #{scan_opts[:timeout]}ms")
    IO.puts("Resolvers: #{resolvers}")
    IO.puts("TLDs: #{scan_opts[:tlds]}")
    IO.puts("WHOIS: #{if scan_opts[:whois], do: "enabled", else: "disabled"}")
    IO.puts("MX Only: #{if mx_only, do: "yes", else: "no"}")
    IO.puts(String.duplicate("=", 50))
    IO.puts("\nGenerating permutations and scanning...\n")

    results = DomainTwistex.analyze(domain, scan_opts)
    stats = results.stats

    permutations = Enum.filter(results.permutations, &(not mx_only or &1.mx_records != []))

    IO.puts(String.duplicate("=", 50))
    IO.puts("#{IO.ANSI.green()}Scan complete!#{IO.ANSI.reset()}")
    IO.puts("Domain: #{results.domain}")
    IO.puts("Total permutations: #{stats.total}")
    IO.puts("Registered: #{stats.found} (resolvable: #{stats.resolvable}, with MX: #{stats.mx})")
    IO.puts("Filtered wildcards: #{stats.wildcard_filtered}")
    IO.puts("DNS errors: #{stats.dns_errors}, timeouts: #{stats.timeouts}")
    IO.puts("Elapsed time: #{format_elapsed(stats.elapsed_ms)}")
    IO.puts(String.duplicate("=", 50))

    if permutations != [] do
      IO.puts("\n#{IO.ANSI.cyan()}Results:#{IO.ANSI.reset()}\n")

      case format do
        "json" -> output_json(permutations, output_file)
        "csv" -> output_csv(permutations, output_file)
        _ -> output_table(permutations, output_file)
      end
    else
      IO.puts("\nNo matching domains found.")
    end
  end

  defp tld_choice(opts) do
    cond do
      Keyword.get(opts, :all_tlds, false) -> :all
      Keyword.get(opts, :pseudo_tlds, false) -> :pseudo
      true -> :common
    end
  end

  defp parse_csv_opt(nil), do: nil

  defp parse_csv_opt(str) do
    str
    |> String.split(",", trim: true)
    |> Enum.map(&String.trim/1)
    |> Enum.reject(&(&1 == ""))
  end

  @doc false
  def parse_locale_opt(value) when value in [:auto, false, nil], do: value

  def parse_locale_opt(raw) when is_binary(raw) do
    case raw |> String.trim() |> String.downcase() do
      v when v in ["", "auto"] -> :auto
      v when v in ["false", "none", "off"] -> false
      code -> code
    end
  end

  defp parse_keywords_opt(opts) do
    case Keyword.get(opts, :keywords_file) do
      nil ->
        if Keyword.get(opts, :priority_keywords, false), do: :priority, else: :default

      path ->
        case File.read(path) do
          {:ok, content} ->
            content
            |> String.split(~r/\r?\n/, trim: true)
            |> Enum.map(&String.trim/1)
            |> Enum.reject(&(&1 == "" or String.starts_with?(&1, "#")))

          {:error, reason} ->
            Mix.raise("Failed to read keywords file #{path}: #{:file.format_error(reason)}")
        end
    end
  end

  defp parse_kinds(nil), do: nil

  defp parse_kinds(kinds) do
    valid = MapSet.new(DomainTwistex.Permutate.kinds())

    kinds
    |> String.split(",", trim: true)
    |> Enum.map(&(&1 |> String.trim() |> Macro.camelize()))
    |> tap(fn names ->
      case Enum.reject(names, &MapSet.member?(valid, &1)) do
        [] -> :ok
        bad -> Mix.raise("Unknown kinds: #{Enum.join(bad, ", ")}")
      end
    end)
  end

  defp output_table(results, output_file) do
    header =
      String.pad_trailing("KIND", 15) <>
        String.pad_trailing("DOMAIN", 40) <>
        String.pad_trailing("IPs", 34) <>
        "MX"

    result_lines =
      Enum.map(results, fn r ->
        ips = r.ip_addresses |> Enum.take(2) |> Enum.join(", ")
        ips = if length(r.ip_addresses) > 2, do: ips <> "...", else: ips

        mx =
          case r.mx_records do
            [] -> "-"
            [first | _] -> String.slice(first.server, 0, 25)
          end

        name = if r[:unicode], do: "#{r.unicode} (#{r.fqdn})", else: r.fqdn

        String.pad_trailing(r.kind, 15) <>
          String.pad_trailing(name, 40) <>
          String.pad_trailing(ips, 34) <>
          mx
      end)

    write_output(
      Enum.join([header, String.duplicate("-", 120) | result_lines], "\n"),
      output_file
    )

    IO.puts("\nTotal: #{length(results)} domains")
  end

  defp output_json(results, output_file) do
    results
    |> Jason.encode!(pretty: true)
    |> write_output(output_file)
  end

  @csv_headers ~w(kind fqdn unicode ip_addresses public_ips internal_ips ip_flags
                  mx_records nameservers http_status https_status title tls_issuer
                  tls_age_days registrar creation_date whois_age_days
                  shares_nameservers shares_ips shares_mx redirects_to_original web_only)

  defp output_csv(results, output_file) do
    rows =
      Enum.map(results, fn r ->
        server = if is_map(r.server_response), do: r.server_response, else: %{}
        http = Map.get(server, :http) || %{}
        https = Map.get(server, :https) || %{}
        tls = Map.get(server, :tls) || %{}
        whois = r.whois || %{}
        signals = r[:signals] || %{}

        [
          r.kind,
          r.fqdn,
          r[:unicode],
          Enum.join(r.ip_addresses, ";"),
          Enum.join(r.public_ips, ";"),
          Enum.join(r.internal_ips, ";"),
          Enum.join(r.ip_flags, ";"),
          r.mx_records |> Enum.map(& &1.server) |> Enum.join(";"),
          Enum.join(r.nameservers, ";"),
          http[:status_code],
          https[:status_code],
          https[:title] || http[:title],
          tls[:issuer],
          tls[:age_days],
          whois[:registrar],
          whois[:creation_date],
          whois[:age_days],
          signals[:shares_nameservers],
          signals[:shares_ips],
          signals[:shares_mx],
          signals[:redirects_to_original],
          signals[:web_only]
        ]
        |> Enum.map_join(",", &csv_field/1)
      end)

    write_output(Enum.join([Enum.join(@csv_headers, ",") | rows], "\n"), output_file)
  end

  defp csv_field(nil), do: ""

  defp csv_field(value) do
    value = to_string(value)

    if String.contains?(value, [",", "\"", "\n", "\r"]),
      do: "\"" <> String.replace(value, "\"", "\"\"") <> "\"",
      else: value
  end

  defp write_output(output, nil), do: IO.puts(output)

  defp write_output(output, file) do
    File.write!(file, output)
    IO.puts("Results written to #{file}")
  end

  defp format_elapsed(ms) when ms < 1_000, do: "#{ms}ms"
  defp format_elapsed(ms) when ms < 60_000, do: "#{Float.round(ms / 1_000, 1)}s"

  defp format_elapsed(ms) do
    minutes = div(ms, 60_000)
    seconds = Float.round(rem(ms, 60_000) / 1_000, 1)
    "#{minutes}m #{seconds}s"
  end
end
