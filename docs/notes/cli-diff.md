# `tlskit diff` (branch `cli-diff`, 2026-12-25)

The user reference is the section `diff` of `docs/cli.md`; this is the design and the evidence. Rows: `ROADMAP.md` M11, the
four rows after the foundation's. No change to the core, `tlskit-io` or `tlskit-pki`, and no new handshake path: every live
side of a comparison is `observe::observe` of the foundation (`docs/notes/cli.md`).

## What was built and where

| File | What |
|---|---|
| `tlskit-cli/src/diff.rs` | the command: the three forms (several targets, `--all-addresses`, `--against FILE`), the work queue, `compare`, the two tables, the JSON lines, the exit code |
| `tlskit-cli/src/saved.rs` | the saved format: a bounded reader of the JSON the tool writes (`parse_values`), `facts_of_observation` and `facts_of_chain` (from JSON to named values), `load` (JSON, PEM or DER) |
| `tlskit-cli/src/out.rs` | `exit::DIFFERENT` (8) |
| `tlskit-cli/src/lib.rs` | the command in the dispatch, in `help`, the top help, the examples and the exit code text |
| `tlskit-cli/tests/diff.rs` | 17 tests |

## Decisions

* **One comparison for the three forms.** Every form produces a list of sides, each with named values (`saved::Facts`); the
  saved file is simply the first side. So `--against` works with several targets and with `--all-addresses` without a line
  of its own, and "every node still serves the saved chain" is one command.
* **A live side is compared through its JSON.** `check` takes `Observation::json()` and gives it to the same
  `facts_of_observation` that reads a saved file. A saved value and a live one are therefore equal exactly when the tool
  would have written the same text: there is no second rendering of a field that could drift from the first. The cost is
  that the comparison is on display text (`EC P-256`, the RFC 4514 subject), which is what a person compares anyway; the
  fingerprints are what decide whether a certificate is the same one.
* **Known, none and absent are three things.** A field a side does not know (a PEM chain knows no cipher suite) keeps that
  side out of the field: it is compared among the others, and a field fewer than two sides know is not compared at all. A
  field that is known to have no value (no ALPN, `null` in the JSON) is a value and differs from a value. A field of a
  certificate beyond the end of a chain is `absent`, so a missing intermediate shows as a difference in `chain-length`
  and in every field of that certificate.
* **What is not compared:** the address, the name sent in `server_name` (it is what the client chose), the timings, the
  `signature` word (a signature that fails makes the target `unchecked`), and the size of a stapled OCSP response (two nodes
  staple responses fetched at different times; only whether one was stapled is a fact about the configuration).
* **The table is grouped by value, not laid out one column per target.** With fingerprints of 64 hex digits a column per
  target is unreadable from the third target on, and the question a person has is "which nodes present the other value".
  Each field that differs lists its values, the first side's first, each with the targets that presented it.
* **Exit codes: 8 is new, 7 is reused.** 7 already means "a target could not be checked" in `expiry`, and means the same
  here. 8 is "the sides differ". 8 wins over 7, as 6 wins over 7 in `expiry`: a difference among the targets that answered
  is a definite answer, and the summary line still counts the ones that did not answer. When fewer than two sides are left
  nothing was compared: that is 7, never 0, because "no difference" would then be a statement about nothing. The one case
  with fewer than two sides and no failure is `--all-addresses` on a name with one address: exit 0 with a warning.
* **A baseline that cannot be used ends the run:** exit 4 when the file cannot be read, exit 1 (`baseline_unreadable`) when
  it is not a saved observation or chain. Not 2, because whether the file is good is not a property of the command line; and
  not 7 or 8, because a scheduled job must tell "the server changed" from "my baseline is gone". The order is usage, then
  the file, then the network, so neither a bad flag nor a bad file causes a connection (a test counts the connections).
* **`--all-addresses` compares all addresses or none.** `reach::Reach::candidates` stops at 8 addresses because it looks for
  one that answers. Here leaving one out would report agreement about a node that was never looked at, so the command has
  its own resolution (`diff::all_addresses`) with a bound of 64 and refuses a name that has more. Each address becomes a
  `Reach` of the same target with `address` set, so the name stays in `server_name` and the pre-TLS steps and any other
  setting of the reach apply unchanged. The JSON says `address_source: "resolved"` for these, not `--address`.
* **`--sni` is allowed with several targets**, unlike in `expiry`: one name sent to two addresses is the other way to
  compare two nodes of one service. `--address` stays refused with several targets (one address for all of them is a
  comparison of a server with itself).
* **`--chain-only` instead of a field selector.** A baseline is usually about the certificate. A PEM baseline is that by
  construction; `--chain-only` gives the same with a JSON baseline or between live targets. A list of fields to leave out
  was not built: one obvious way first.
* **The saved format is the output of `tlskit cert HOST:PORT --json`,** whole. No `--save` flag was added to `diff`: the
  command that looks at one server already writes the object. The reader picks the one `observation` object out of the
  lines, so the file needs no editing, and refuses a file with two (the output of `diff --json` itself holds one per target).
  Since the review of 2026-12-25 `cert HOST:PORT --save PATH` writes that object to a file itself: a redirect of `--json`
  is shell plumbing, and Windows PowerShell 5.1 rewrites the text as UTF-16, which the reader now refuses by name. The
  flag is on `cert`, the command that looks at one server; `diff` still has none. The names of an object's members are
  kept in a set while it is read, so a file with one very wide object is not read in quadratic time.
* **The JSON reader is strict and small.** It exists to read what `json.rs` writes. It takes the RFC 8259 grammar except
  where a limit is the safer reading for a baseline: no fractions or exponents, no number beyond 64 bits, no half surrogate
  pair, no object that names a member twice (a file that shows one value to a person reading it and another to the tool is
  not a baseline), 32 levels, 100,000 values, 4 MiB. Messages give the octet position and never the content.
  `docs/sources.md` lists what was read and where the reader is narrower than the grammar.
* **Text from the file is hostile too.** A saved subject goes through `names::safe_text` in the table like a live one, and
  through the encoder's escapes in `--json`.

## For the integrator

* `diff` builds each `Reach` with `Reach::from_args` in two places only, `diff::target_jobs` and `diff::address_jobs`. A
  branch that adds a pre-TLS step or a proxy pushes its step there (and adds its flags to `diff::spec`), as for `expiry`.
* With a proxy (`Reach::dial`), `--all-addresses` as built resolves the **target's** name on this machine and sets
  `Reach::address`, which the foundation applies to whatever is dialled, that is, to the proxy. The two do not mean
  anything together; until someone decides what they should mean, refuse the combination.
* `exit::DIFFERENT` is 8. If another branch took 8 for something else, one of the two has to move.

## Tests (`tlskit-cli/tests/diff.rs`, 17)

Peers: `tlskit listen` on 127.0.0.1 and on `::1` with the fixtures `p256`, `p384` (another certificate) and `p256` held to
TLS 1.2 (the same certificate, another connection), and scripted sockets that count connections or say nothing. **No
third-party peer.** The reader and `compare` are also tested as library functions. `all_addresses_compares_every_address_of_one_name`
needs a name with an IPv4 and an IPv6 address for its second half and uses `localhost` with one listener on each loopback
address at the same port; on a machine without a dual-stack `localhost` that half prints a line and returns, and the first
half (literals, the family flags, one address, one address against a baseline) still runs. It ran in full here (Windows 11).

## Mutation checks (2026-12-25, one at a time, each restored; `cargo test -p tlskit-cli --test diff <filter>`)

| Mutant | Caught by |
|---|---|
| `compare`: a field one side knows is compared | `a_field_is_compared_among_the_sides_that_know_it` |
| `FieldDiff::differs`: more than two values needed | `servers_that_present_the_same_exit_0_and_servers_that_differ_exit_8` |
| `Facts::get`: a certificate past the end is unknown instead of absent | `a_field_is_compared_among_the_sides_that_know_it` |
| unchecked wins over different | `a_target_that_cannot_be_observed_is_exit_7_and_a_difference_wins` |
| unchecked exits 0 | same |
| different exits 7 | `json_lines_say_what_was_seen_which_fields_differ_and_the_result` |
| `--chain-only` ignored | `the_connection_is_compared_too_unless_chain_only` |
| `--all` ignored | `servers_that_present_the_same_exit_0_and_servers_that_differ_exit_8` |
| the results in the order the workers finished (reversed) | same |
| the second of two equal targets not numbered | same |
| a `null` member read as unknown | same (15 fields instead of 16) |
| no bound on the number of targets | `usage_errors_are_found_before_any_connection` |
| as many workers as targets | `concurrency_bounds_the_connections_in_flight` |
| `--all-addresses`: the address not set on the reach | `all_addresses_compares_every_address_of_one_name` |
| `--all-addresses`: `address_source` left as `--address` | same |
| the warning for one address removed | same |
| the baseline read before the usage checks | `a_baseline_that_cannot_be_read_ends_the_run_before_any_connection` |
| table values not made safe | `text_from_a_saved_file_cannot_drive_the_terminal` |
| reader: a member named twice accepted | `the_json_reader_takes_the_grammar_and_nothing_more`; `a_saved_file_that_is_something_else_is_refused` |
| reader: no depth limit for arrays, for objects (two mutants) | `the_json_reader_is_bounded_in_depth_and_in_the_number_of_values` (the test process overflows its stack) |
| reader: no bound on the number of values | same |
| `load`: no size bound | same |
| reader: the surrogate pair combined without the offset | `the_json_reader_takes_the_grammar_and_nothing_more` |
| reader: a high surrogate without its pair accepted | same |
| reader: leading zeros accepted | same |
| reader: a raw control character in a string accepted | same |
| `facts_of_chain`: `sha256` optional | `a_saved_file_that_is_something_else_is_refused` |
| `facts_of_chain`: no bound on the chain | same |
| `load_json`: several observations, the last one taken | same |
| `load`: a certificate of a PEM baseline that does not parse is let through | same |
| `facts_of_chain`: fingerprints not lower-cased | `a_saved_file_is_an_observation_a_chain_object_or_certificates` |
| `facts_of_observation`: `ocsp` not read | same |
| `facts_of_chain`: `sans` not read | `json_lines_say_what_was_seen_which_fields_differ_and_the_result` |

36 mutants, all caught. One mutant did not compile as first written (a match arm removed) and was rewritten; no test had to
be changed to catch a mutant.

## Not built, and not verified

* **`--all-addresses` beyond 64 addresses** is refused, and that refusal has no test: it needs a name with 65 addresses, and
  the suite has no resolver of its own. The bound is one comparison in `all_addresses`.
* **Only what one resolver answer shows.** The command asks the system resolver once. It does not query the authoritative
  servers, does not follow a geographic or weighted answer, and cannot see nodes behind one address (a load balancer that
  terminates on one IP). For that, name the nodes as targets with `--sni`.
* **The scope of a link-local IPv6 address is dropped** when an address from the resolver is handed to the reach
  (`Reach::address` is an IP and a port). A name that resolves to a link-local address would not connect.
* **No field selector** beyond `--chain-only`, no `--targets-file` (as `expiry` has), no `--save` flag.
* **No comparison of extensions the observation does not expose.** The foundation's observation has the version, suite,
  group, signature scheme, ALPN and the stapled-response count; it does not expose, for instance, the server's
  `supported_groups` or whether a session ticket was sent, so `diff` cannot compare them.
* **No third-party peer** took part in any test; nothing here is an interoperability claim.
* `saved::parse_values` is narrower than RFC 8259 on purpose (`docs/sources.md`); it is not a general JSON parser.
