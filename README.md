# wbft-inspector

`wbft-inspector` checks implementations of WBFT, the consensus protocol of
StableNet, against the public specification
[wbft-spec](https://github.com/0xmhha/wbft-spec). It is an observer in the
sense of wbft-spec A-11 (conformance class `OB`): it does not behave as a
node, it decides from what nodes and implementations produce whether they
followed the requirements tagged `Observable:`.

It runs as a batch command and writes one JSON report per run. It has two
commands that decide requirements:

- `check` reads consensus event streams (JSON Lines) written by a node or a
  simulator and runs the checkers of the checker catalog on them.
- `vectors` runs the conformance vectors of wbft-spec against an
  implementation through the adapter protocol `wbft-vector/1` (A-11 §3.4)
  and reports every case and every requirement the cases cover.

`reconstruction` independently validates one reconstructed comparison packet
and preserves its original source pointers. It does not decide requirements;
see [reconstructed step review](#reconstructed-step-review).

This is the first public version. The checkers cover part of chapters A-05
(consensus state machine) and A-06 (timers); see [Coverage](#coverage).

## Build

Go 1.26.8 or later. The inspector module depends on the Go standard library
only.

```sh
go build -o bin/wbft-inspector ./cmd/wbft-inspector
go build -o bin/self-adapter ./adapters/self    # optional, see "vectors"
```

## check: event streams

```sh
wbft-inspector check --events events/ --chain-config genesis.json --out report.json
```

- `--rpc URL --from N --to M --chain-config FILE` reads bounded canonical
  header ranges. Use `--blocks DIR` for zero-padded block RLP files, or
  `--header-cache DIR --offline` to repeat a captured snapshot. A cache
  is bound to chain ID, genesis hash, node label and sanitized RPC origin;
  checksums detect corrupt files. `--header-node LABEL` identifies whose
  current seals are observed. The behaviours and chain rules a node
  declares in its events apply to the header checks only when LABEL is
  that node's address (in any letter case); the default `rpc` binds the
  copy to no node. RPC batches have at most 100 requests, at
  most five per second, transport retries and optional-method probes.
  Network and range metadata connect the report to analyzer header views.
- The independent header model checks eight public content requirements:
  difficulty, uncle hash, gas-limit bound, forbidden optional fields,
  gas-used bound, extra decoding, and signature recovery to Coinbase.
  Recovery does not bind Coinbase to the actual proposer's node key:
  that part remains `PARTLY_DECIDED` with `OBSERVER_SCOPE`. Genesis is
  excluded from proposal/import checks. These are content checks; node
  rejection order, aggregate signatures, execution state and the other
  P0 checks are not inferred from valid headers.
- Header observations compare scheduled/actual proposers and own/child
  previous seals. They do not turn schedule differences or late seals
  into failures. All occurrences are counted; evidence retains at most
  20 pointers per group, including the validator address and both the
  own header and child proof. Header payload/state values are not copied.
- `--events PATH` (repeatable) is an event stream file or a directory of
  `*.jsonl` files. Each line is one event with the common fields `v` (format
  version 1), `node`, `run`, `seq`, `t_wall`, `t_mono_ns`, `kind` and
  optionally `view`, `step`, `imp`, `src`, followed by the fields of the
  kind (`ROUND_ENTER`, `TIMER_ARM`, `SEND`, `MSG_OUTCOME`, ...). The
  [wbft](https://github.com/0xmhha/wbft) node and its simulator
  (`conformance/sim`) write this format; its schema is wbft's
  `observe/event/schema/events-v1.json`. A copy pinned to a wbft commit is
  in `internal/events/testdata` (`events-v1.ref` names the commit), and the
  tests check that the kinds, the field names and the compared values the
  checkers use are in it. No checker reads the records of an application
  module (`src` is `app`): the module owns their kinds. Another record of an
  unknown kind is reported in `errors`.
  A node whose event writer fell behind writes
  `{"type":"dropped","node":…,"run":…,"count":N,"from_seq":S}` in place of
  the N records from seq S. Such spans, and seq gaps without such a
  record (reported as input errors), are lost: a `FAIL` anchored at an
  event of that run becomes `CANNOT_DECIDE` with the reason `MISSING_DATA`,
  since the lost records may hold what the checker found missing.
  The records of a killed process can end inside a step, for example after
  the PREPARE quorum and before the COMMIT. A record that is missing in the
  last step of a run is therefore `CANNOT_DECIDE` with the same reason,
  unless the stop of the engine follows.
- `--logs NODE=PATH` (repeatable, with `--log-profile FILE`) reads the JSON
  log of a node that has no event stream, through the implementation
  profile its build publishes (`wbft-log-profile/1`; wbft's
  `cmd/wbft-logprofile` writes it and `wbft_nodeInfo.logProfile` names it).
  A log has no monotonic time, so only the checkers that use none judge a
  log run, and only when the log shows both consensus modules at trace
  from its start. Other log runs are `CANNOT_DECIDE`, with the reason
  `NEEDS_NODE_FEATURE` (the checker needs the event stream) or `LOG_LEVEL`
  (records may be missing).
- `--rejections NODE=PATH` (repeatable) reads the blocks and proposals a
  node rejected (`wbft_rejections`): the RPC response, a file of its
  records as JSON Lines, or the node's `rejections` store directory. It is
  read with the node's frame dump.
- `--chain-config FILE` is a genesis file (or its `config` object). The
  timer checkers need it to compute `round_timeout(config_at(h), r)` and
  `RT(h)`; without it those requirements are `CANNOT_DECIDE` with the reason
  `MISSING_DATA`.
  Its `chainId`, when present, lets WBFT-HDR-060 check the randao reveal
  of proposals (step H18).
- `--checks` selects requirement IDs, priorities (`P0`, `P1`, `P2`, `V`) or
  checker-name globs (`timer.*`); the default is the whole catalog.
- `--require-decided FILE` lists requirement IDs (one per line, `#` starts a
  comment) that must end `PASS` or `FAIL`; otherwise the exit code is 2, and
  the errors of the report and the output name the undecided instances, up
  to 20 per requirement. Use it to state which requirements a scenario must
  exercise.
- `--min-coverage R` sets the lowest share of passed instances a partly
  decided requirement may have (below it the exit code is 2).
- `--fail-on` (default `critical,high,medium`), `--clock-model`,
  `--sched-ms`, `--margin-ms`: see `wbft-inspector check -h`.

A check keeps all records in memory: 4.5 GB for 466,000 events and 1.3
million frame records. Garbage may grow to half the size of the records, and
not to their full size as is the default of Go. The environment variable
`GOGC` changes this.

Every requirement gets one verdict. A checker decides each instance of a
requirement (a timer, a message, a view change), and the instances give the
verdict:

| Instances | Verdict |
|---|---|
| any failed | `FAIL` |
| all passed | `PASS` |
| some passed, the others undecided, none failed | `CANNOT_DECIDE`, reason `PARTLY_DECIDED` |
| all undecided | `CANNOT_DECIDE`, with the most frequent reason, such as `MISSING_DATA`, `OBSERVER_SCOPE` or `CLOCK_UNCERTAINTY` |
| none | `CANNOT_DECIDE`, reason `NOT_EXERCISED` (the situation did not occur) |

A requirement whose checker is not implemented yet is `NOT_RUN`. A
requirement is `PASS` only when every instance was decided and passed: an
undecided instance may hide a failure. Each result's `coverage` counts the
passed, failed and undecided instances apart, with the reasons of the
undecided ones. A `PARTLY_DECIDED` result also says in its `detail` how
many instances passed and how many could not be decided, and how many of
those are `NOT_IN_BUILD`, which may be failures that a node's declared
behaviours explain (see [Builds](#builds)). The summary counts
`partly_decided` as part of `cannot_decide`. `check` ends by writing the
counts on standard error in one line, for example:

```
check: 87 requirements: 16 passed, 0 failed, 35 could not be decided (2 of them partly passed), 36 not run
```

Time comparisons use the monotonic clock of one node: a measured duration
`d` against an expected `t` passes within `[t, t + sched]`, fails beyond a
further `margin`, and is `CLOCK_UNCERTAINTY` in between.

A machine that stands still holds up the timers of all its nodes. With
`--clock-model shared-host`, a round timer that expired too late is
`OBSERVER_SCOPE` when none of the nodes recorded an event from the deadline
until `sched + margin` before the expiry, and at least two nodes ran all
that time. One record of any node in that time, or a single node in the
input, leaves it a failure, and so does a wall clock that was set while the
timer ran, since the times of the nodes' records cannot be compared then.

A host may set its wall clock while the nodes run. The events carry the
monotonic time too, and `t_wall - t_mono_ns` of a run changes only then. A
record that contradicts the wall clock (WBFT-TIMER-030, -040, -042 and -043)
fails only when it contradicts the clock as it was before and as it is after
the change, where both could have been read. It is `CLOCK_UNCERTAINTY` when
it contradicts one of them, and the message says by how much the clock was
set. A change of up to the margin is not taken into account.

For a timer restored after WAL replay, its arm event is written after the
timer is scheduled. When the event supplies `deadline_mono_ns`, the round
timeout and first ROUND-CHANGE checks use its logical origin only after
matching a continuous canonical replay lifecycle, timer identity and live
expiry. Contradictory or incomplete explicit evidence remains undecided.

An older restored arm can also use the measured scheduler origin when a
complete R01 transcript passes format validation and full operation replay.
This path requires one closed single-engine run, a unique matching restored
arm, queued expiry and dequeue, exact timer identity and callback entry
clocks, and a bound stop and lifecycle clear. Checker evidence refers to the original
event and R01 positions. A later asynchronous writing timestamp does not
establish whole-run clock continuity. Without this complete proof, the older
arm keeps its original timing interpretation. Clock tolerances and original
event timestamps are unchanged.

## Node header variants

A header variant is one node's observed header for a height and WBFT block
hash. For a decodable, difficulty-one WBFT header, the hash is computed with
the current `PreparedSeal` and `CommittedSeal` removed and `Round` set to zero.
Two node copies can therefore have the same block hash while their current round, signer bitmaps and
aggregate signatures differ. The child's `PrevRound` and previous seals
remain part of the child's hashed content; they are a separate observation.

Scope own-header observations to their input snapshot and `--header-node`
label. The source fingerprint includes the full observed header, including
fields excluded from the block hash. A shared block hash alone does not
identify one exact header variant or establish globally identical own seals.
Apply content checks to the observed variant. A differing signer bitmap,
round or additional seal by itself is not an inspector failure.

Network participation uses a parent-linked child's previous seals and the
validator set governing the preceding height. Without that child, it remains
unknown. Keep a node-copy round distinct from a child-backed decision round;
these observations alone do not validate aggregate signatures, execution
state or message timing.

## vectors: conformance vectors

```sh
wbft-inspector vectors --impl "path/to/adapter" --vectors wbft-spec/spec/vectors --out report.json
```

The runner reads `<runner>/<handler>/<case>/{meta,input,expected}.yaml`,
rejects files outside the YAML subset of WBFT-VEC-013, and fails the run
(exit 3) when a file of the selection was not read (WBFT-VEC-012). Each case
goes to the adapters that list its handler, in the order of `--impl`; an
adapter that answers `unsupported` passes the case to the next one. A case
with `expected.yaml` passes when the result is `ok` and the output equals it
key by key; a case without it passes when the operation fails. An adapter
that exits, exceeds the time limit (`--case-timeout`, `--steps-timeout`) or
breaks the protocol is restarted. The report lists every case under
`vectors.cases` and one result per requirement ID the cases name.

`adapters/self` is an adapter around the inspector's own model of the
specification (`chain/config_at`, `timers/round_timeout`,
`validators/quorum`, `validators/proposer`, `state_machine/is_justified`,
`encoding/hash_with_round`, `crypto/seal_data`); CI runs it against the
pinned vectors so that the model the checkers use is the model the
reference computes.

## catalog

```sh
wbft-inspector catalog list [--chapter A-06] [--json]
wbft-inspector catalog coverage --spec wbft-spec/spec --chapters A-05,A-06
wbft-inspector catalog extract --spec wbft-spec/spec --commit <c> --reference <r> --out internal/catalog/data/requirements.json
```

`internal/catalog/data/requirements.json` is the requirement list of the
wbft-spec commit in `spec.lock`, extracted with `catalog extract`.
`internal/catalog/data/checkers.yaml` assigns a checker and a priority to
requirements; it is written in the same YAML subset as the vectors.

## frames: frame dumps

```sh
wbft-inspector frames verify --frames dump/ [--frames dump2/]
```

A frame dump is the R-01 record of the istanbul frames a node sent and
received: `frames-<run>.jsonl` (records `frame`, `outcome`,
`send_suppressed`, `conn`, `dropped`) and the payloads under
`payloads/<ab>/<sha256>`. The wbft node writes it with
`wbft-journal export --format r01`. `frames verify` checks the format: the
common fields, the value sets, one node and run per file, unique `seq` per
run, `of` and `relay_of` naming a received frame, and for every frame its
payload file, sha256, size and `dedup_key` (Keccak-256 of the payload as an
RLP string, wbft-spec A-03). It prints one JSON object per dump and exits
with 1 when a dump has a problem. `check --frames DIR` decides the frame
checkers (see [Coverage](#coverage)) and reports the format problems of the
dump as errors.

Recorded application sync sources use `sync_trace` version 1 or 2 and
`sync_control` notifications and handling records. A node with
`pause_on_resync` or `limit_first_sync_stop` declares version 2; its
exported handling records carry the same fields as those of version 1, and
a later version is refused. A snapshot declaration
can share the scheduler or cache declaration row. The reader checks closed
metadata, snapshot counts, logical request and handling identities, and the
exact journal sequence, segment and offset of a retained original request.
The request may occur physically after its handling record. Source order and
recorded clocks are retained.

Event cursor bounds use the next-sequence interval `[before, after)` and are
separate from journal coordinates. Failed control calls can have an empty
measured interval. Submitted notifications do not measure engine or guard
state. Explicitly incomplete snapshots remain incomplete and do not gain
inferred request coordinates. Source validation authenticates neither an
external downloader nor consensus-policy correctness; this reader support
does not add a sync-policy requirement checker.

## Report

The report follows [`schema/report-v1.json`](schema/report-v1.json)
(`"schema": "wbft-inspector-report/1"`): `run` (tool, build, catalog hash,
specification commit, inputs with their SHA-256, nodes, clock model,
options), `summary` (counts by verdict, priority, tag and node, failures by
severity, exit code), `results` (one per requirement, with coverage, up to 100
violations and 20 undecided samples, each with evidence pointers into the
inputs), `observations`, `vectors` and `errors` (tool errors, not verdicts).
The same inputs and options give the same report except `run.started_at` and
`run.finished_at`.

Exit codes: 0 no failure, 1 a failure of a `--fail-on` severity (vectors: a
failed case), 2 the coverage policy is not met or a failure of a `--fail-on`
severity is undecided because its node declares a behaviour this build does
not know (see Builds), 3 vector files not read, 64 usage error, 69 input
unavailable, 70 internal error.

## Builds

`run.inspector.build` names the build that wrote a report. The build of this
repository is `public`: it knows the requirements of the public specification
only. A requirement ID it does not know (for example in `--checks`,
`--require-decided` or a vector's `meta.yaml`) is reported as `CANNOT_DECIDE`
with the reason `NOT_IN_BUILD` instead of being decided. When a node declares
optional behaviours (a non-empty `improvements` list in `NODE_START`, or an
`imp` field on an event), a failure on that node is also `NOT_IN_BUILD`,
because this build cannot tell which requirements those behaviours change.
A failure of an event, a frame or a downloader notification of a run counts
only what the node declared in that run, so a behaviour enabled in one run
does not hide the failures of another; a failure of a run whose `NODE_START` the input does
not hold, and one not of a run, count what the node declared in any run.
The exception is the behaviours of `check.PublicBehaviours`, whose changed
requirements this build knows. Among them are the restart-safety rules every
wbft node declares: `one_round0_proposal` changes WBFT-SM-032 and
WBFT-SM-082, and `bad_block_release_mark` changes no requirement. The node
options a wbft node declares when its operator enables them change these
requirements:

| Node option | Requirements it changes |
|---|---|
| `commit_watchdog` | WBFT-SM-050, WBFT-TIMER-015, WBFT-TIMER-016, WBFT-TIMER-017 |
| `advance_on_commit_failure` | WBFT-SM-050, WBFT-SM-051, WBFT-SM-089, WBFT-APP-100 |
| `reset_height_state` | WBFT-SM-028, WBFT-SM-029, WBFT-SM-051, WBFT-SM-057, WBFT-SM-080, WBFT-TIMER-015, WBFT-TIMER-017, WBFT-TIMER-041 |
| `scan_ready_backlog` | WBFT-SM-072, WBFT-SM-073 |
| `cancel_stale_retries` | WBFT-SM-077, WBFT-SM-081, WBFT-TIMER-021, WBFT-TIMER-022 |
| `follow_higher_rounds` | WBFT-SM-057, WBFT-SM-058, WBFT-SM-089 |
| `bind_prepared_certificate` | WBFT-SM-024, WBFT-SM-028, WBFT-SM-053 |
| `drop_unbound_extra_seals` | WBFT-SM-020, WBFT-SM-063 |
| `resume_round_proposals` | WBFT-SM-032, WBFT-SM-058 |
| `refresh_round_certificates` | WBFT-SM-035, WBFT-SM-055, WBFT-SM-058, WBFT-SM-059 |
| `clear_current_extra_seals` | WBFT-SM-024, WBFT-SM-067, WBFT-SM-068 |
| `validate_round_proposals` | WBFT-SM-018, WBFT-SM-059 |
| `cap_initial_round_timeout` | WBFT-TIMER-002, WBFT-TIMER-005, WBFT-TIMER-006, WBFT-TIMER-010, WBFT-TIMER-012, WBFT-SM-089 |
| `use_future_time_allowance` | WBFT-TIMER-004, WBFT-TIMER-030, WBFT-HDR-063, WBFT-HDR-081, WBFT-PARAM-033, SNET-CFG-015, SNET-SYNC-052 |
| `limit_future_proposal_wait` | WBFT-SM-038, WBFT-TIMER-030, WBFT-HDR-063 |
| `require_initial_round_budget` | none (it only refuses to start) |
| `preserve_round_deadline` | WBFT-SM-039, WBFT-SM-075, WBFT-SM-089, WBFT-TIMER-012, WBFT-TIMER-023 |
| `keep_stopped_peers` | WBFT-NET-020, WBFT-NET-027 |
| `bind_fresh_proposal_author` | WBFT-SM-034, WBFT-SM-037 |
| `bind_prior_head` | WBFT-SM-067 |
| `verify_merged_prev_seals` | WBFT-SM-067 |
| `check_epoch_info_presence` | WBFT-HDR-080, WBFT-HDR-131 |
| `defer_validator_start` | WBFT-SM-022, WBFT-SM-026, WBFT-SM-050, WBFT-SM-051, WBFT-SM-057, WBFT-SM-089, WBFT-APP-040, WBFT-TIMER-011, WBFT-TIMER-015, WBFT-TIMER-016, WBFT-TIMER-017, WBFT-TIMER-023, WBFT-TIMER-031 |
| `drop_legacy_inbound` | WBFT-NET-012, WBFT-NET-020, WBFT-NET-023, WBFT-NET-024, WBFT-NET-027, WBFT-MSG-050, WBFT-PARAM-002 |
| `prev_seal_by_parent_hash` | WBFT-HDR-030, WBFT-APP-003, WBFT-SM-067 |
| `allow_32_byte_vanity` | WBFT-HDR-018 |
| `advance_on_commit_header_failure` | WBFT-SM-049, WBFT-SM-050, WBFT-SM-051 |
| `disconnect_invalid_signers` | WBFT-NET-044 |
| `pause_on_resync` | SNET-SYNC-030 |
| `limit_first_sync_stop` | SNET-SYNC-030 |
| `require_low_s_messages` | WBFT-CRYPTO-014, WBFT-MSG-003, WBFT-SEC-041 |
| `require_canonical_round_changes` | WBFT-MSG-032, WBFT-ENC-090 |
| `ignore_local_bad_blocks` | WBFT-HDR-061, WBFT-SEC-081, WBFT-APP-100, WBFT-SM-024 |

A node that declares only behaviours of the list keeps its failures of every
requirement they do not change.

The chain-level consensus rules of a wbft chain configuration
(`wbftRules.consensusRules`) are not node behaviours: a node writes every
configured rule with its activation height in the `rule_activations` object
of `NODE_START`, and lists in `improvements`, with the source `chain`, the
rules active when it starts. A rule changes the requirements of
`check.ChainRules` from its activation height on, and nothing below it; a
failure of such a requirement at or above the activation is `NOT_IN_BUILD`,
and `MISSING_DATA` when the instance has no height. The height of an
instance is the number of its header, the view sequence (or the `number`) of
its event, or the sequence of the consensus message of its frame.

| Chain rule | Requirements it changes |
|---|---|
| `rejectNumberJump` | WBFT-HDR-070, WBFT-HDR-080 |
| `minimalSealerBitmap` | WBFT-HDR-100 |
| `stableCandidateSort` | WBFT-EPOCH-016, WBFT-EPOCH-020, WBFT-EPOCH-021 |
| `firstProposerDiligenceCap` | WBFT-EPOCH-013, WBFT-EPOCH-020, WBFT-EPOCH-021 |
| `committedEpochDiligence` | WBFT-EPOCH-008, WBFT-EPOCH-013, WBFT-EPOCH-020, WBFT-EPOCH-021 |
| `replayPerBlockPolicy` | WBFT-EPOCH-013, WBFT-EPOCH-020, WBFT-EPOCH-021 |
| `epochInfoInProposal` | WBFT-EPOCH-007, WBFT-EPOCH-020, WBFT-EPOCH-021 |
| `blsRandao` | WBFT-HDR-014, WBFT-HDR-060, WBFT-HDR-089, WBFT-CRYPTO-050 |
| `roundChangeDomain` | WBFT-MSG-002, WBFT-MSG-003 |

The reveal checks follow a `blsRandao` activation of the chain configuration
given (`--chain-config`), so a failure of WBFT-HDR-014 stays a failure when
that configuration has the activation the node declares, and is
`INCONSISTENT_INPUT` when it has another or none. The content check applies
the BLS reveal from the configuration's activation, so a lower one makes a
WBFT-HDR-014 failure `INCONSISTENT_INPUT` from there, below the node's
activation too. The proposal order check (WBFT-HDR-060) applies the ECDSA
reveal (H18) only when the configuration has a chain id and no activation;
then a failure of it at or above the node's activation is
`INCONSISTENT_INPUT`, and otherwise it stays a failure, since the steps the
check applies do not read the reveal. A chain rule this build does
not know leaves every failure of the node undecided, as an unknown behaviour
does.

A failure that a behaviour this build does not know may explain is not
hidden. Besides its `CANNOT_DECIDE` instance, the report has an observation
of kind `undecided_failure` for each node and requirement: `imp` names the
behaviours this build does not know, `count` the failed instances and
`evidence` the first of them. `check` prints the same line on standard
error, and when the severity of the requirement is one of `--fail-on` it adds
a `coverage policy` error and exits with 2 instead of 0. A node that declares
such a behaviour but fails nothing exits cleanly.

Checkers and catalog rows are registered at init time (`check.Register`,
`catalog.Register`). Another build can compile in further packages that
register checkers, for example with `go build -overlay`, without changes to
this repository; `run.inspector.catalog_sha256` then differs as well.

## Coverage

Chapters A-05 and A-06 have 70 requirements tagged `Observable:` in the
pinned specification. All 70 have a checker in this version: 65 decide
them, and 5 observe an allowed behaviour (below).

| Chapter | Implemented (decided from event streams) |
|---|---|
| A-05 | WBFT-SM-011, -012, -013 (relay after OK, no relay after ERR), -014 (self-delivery), -020 (disposition after `check_message`), -030 (round timer on entering a view), -039 (PRE-PREPARE acceptance order), -043 (Prepared on PREPARE quorum), -046 (decide on COMMIT quorum), -048 (exactly `Q` seals in each seal list of a decision), -049 (ROUND-CHANGE for round + 1 after a failed finalize), -050 (timer not stopped after the decision), -057 (F+1 rule), -077 (retry timeout), -089 (cause of an own ROUND-CHANGE) |
| A-06 | WBFT-TIMER-001 (timers on the monotonic clock across a wall-clock jump), -002, -005, -006, -007, -008 (round timeout per `config_at`, with the clamp to `MAX_INT64` ns), -003, -020 (retry timer `RT(h)`), -010, -012 (arming on view entry and acceptance), -013, -033 (cancellation on arming), -030 (future PRE-PREPARE deferral), -004 (`AFBT` from the base configuration only), -031 (processing of the deferred PRE-PREPARE when its timer expires), -032 (one deferred PRE-PREPARE), -014 (stale expiry), -015, -017 (expiry actions), -016 (not cancelled on COMMIT quorum), -018 (engine stop), -021, -022 (retry expiry), -023 (retry not cancelled on quorum), -040 (build wait until `Time(h - 1) + BP(h)` in round 0), -041 (no build wait for round >= 1), -043 (no round-0 PRE-PREPARE before `Time(h - 1) + BP(h)`) |

The `MAY` rules that allow a behaviour rather than require one have no
failure of their own: what the behaviour leads to is decided by the checkers
of the rules it touches. Their checkers observe it. Each occurrence is a
`PASS` instance whose message says that the behaviour is allowed and not a
defect, and without one the requirement is `NOT_EXERCISED`. They never fail,
so their `PASS` counts occurrences; it is not a conformance verdict.

| Chapter | Observed (allowed behaviour) |
|---|---|
| A-05 | WBFT-SM-078 (own PREPARE or COMMIT processed as an extra seal), -080 (round timeout processed before a pending NewHead), -081 (retry timeout processed after its timer was stopped), -082 (two round-0 PRE-PREPAREs for one view), -091 (ROUND-CHANGE `(h, r + 1)` after deciding `(h, r)`) |

WBFT-SM-078 is observed for each outcome of an own PREPARE or COMMIT
(`MSG_OUTCOME` via `self`) of check `EXTRA_SEAL`: the node had reached
`Prepared` (`Committed`) on other validators' votes before its own vote was
delivered to itself, so its own seal is missing from the seal list it
builds. WBFT-SM-047 and WBFT-SM-048 decide those seal lists from the votes
the node stored, so they do not require the node's own index.

WBFT-SM-080 is observed for each live round-timer expiry that the node
processed after its application had announced the head of the expiry's
sequence (a `NEW_HEAD` of the same run, which a node records before its
core processes the head), so the node stayed in the decided sequence
(case 2 of A-05 §14.2), and for each one in a step that entered
`(head + 1, 0)` by branch `CATCH_UP` with cause `timeout` and a requested
round above 0 (case 3). A wbft node cannot show case 3: its core takes a new
head only from the NewHead input.

WBFT-SM-081 is observed for each retry-timer expiry processed in a step
while the timer it belongs to (armed in the same run and engine run) was no
longer the live one: cancelled when the node entered a round or accepted a
PRE-PREPARE, or replaced by a later arm. What the node does on it is
decided by WBFT-SM-077, WBFT-TIMER-021 and WBFT-TIMER-022.

WBFT-SM-082 is observed for each own PRE-PREPARE (`SEND` cause `broadcast`)
of a round-0 view whose bytes differ from those of the node's earlier
PRE-PREPAREs of that view in the same engine run. A wbft node with the
public default `one_round0_proposal` sends one. A receiver that sees both
reports them as equivocation evidence (WBFT-SEC-041); WBFT-SM-083 bounds
only PREPAREs and COMMITs.

WBFT-SM-091 (observers must not count it as a fault) is observed once per
decision (`FINALIZE_HANDOVER` of `(h, r)`) after which, in the same engine
run, the node sent its own ROUND-CHANGE of `(h, r + 1)`; such a message
precedes the processing of the NewHead of `h`, which moves the node to a
later sequence. The message gives the time from the hand-over to the
ROUND-CHANGE, `round_timeout(r)` with the chain configuration, and when the
head had been announced: the rule's measure of block import time against
`round_timeout(r)`. The cause of the ROUND-CHANGE is decided by
WBFT-SM-089.

WBFT-SM-048 is decided from the node's `FINALIZE_HANDOVER` records, whose
sealer lists come from the header the node handed to the application: each
list must have exactly the quorum of the `QUORUM` record of the decided view
(the COMMIT quorum in the step of the decision, the last PREPARE quorum of
the view before it in the same engine run). The stream carries no validator
list, so the sealer indices are not matched with the senders of the votes. A
decision without a PREPARE quorum of its view in the engine run (a node that
resumed `Prepared` from its write-ahead log) is undecided, and so is a record
without sealers in either list.

WBFT-SM-049 is decided for each COMMIT outcome of row 22 of the outcome
table (the quorum was reached and finalize failed): in that step the node
must broadcast a ROUND-CHANGE for `(h, r + 1)`, where `(h, r)` is the view
of the COMMIT, and must neither enter another view nor leave `Committed`.
The wbft simulator never fails a finalize, so its streams do not exercise
it.

WBFT-TIMER-032 (arming a future-PRE-PREPARE timer cancels the previous one,
whose PRE-PREPARE is then not re-processed from the timer) is decided for
each future-timer arm while another future timer was armed when the step
began. The cancellation is judged as for WBFT-TIMER-033: a `TIMER_CANCEL` of
the previous timer in the step passes, and without one only a measured
scheduler source can tell a missing cancellation from a queued expiry. A
later expiry of the previous timer handled as live (`stale` false) fails
unless its deadline had passed when the new timer was armed.

WBFT-TIMER-030 (a PRE-PREPARE whose time is after the clock plus `AFBT` is
not accepted or relayed and is deferred by a future timer of `Time - now`)
takes `now` as the step's wall-clock time, or later within `--sched-ms`, and
`AFBT` from the chain configuration. Each `PREPREPARE_ACCEPT` passes when
the proposal's time is not ahead of the step's time plus `AFBT`, and fails
when it is ahead even with the scheduling bound and the margin. Each
`PROPOSAL_DEFERRED` must come with a future-timer arm and neither an
acceptance nor a relay of that PRE-PREPARE in its step; with the proposal's
time from an accepted PRE-PREPARE of it, a deferral of a proposal that is
not in the future fails, and the timer must last `Time * 10^9` minus the
step's time, less up to the scheduling bound and the millisecond truncation.

WBFT-TIMER-001 (every timer runs on the monotonic clock; a wait computed
from the wall clock is not recomputed when the wall clock changes) is
decided for each round, retry or future timer that expires live while the
node's wall clock moved: within a run, `t_wall - t_mono_ns` changes only
when the wall clock is set, and the change from the arm to the expiry must
exceed the scheduling bound plus the margin. The instance passes when the
monotonic time from the arm to the expiry matches `duration_ms` as for the
duration checkers. It fails when it does not and the wall-clock time shows a
timer on the wall clock: after a wall clock set back, an expiry late on the
monotonic clock whose wall-clock time matches `duration_ms`; after one set
forward, an expiry early on the monotonic clock once the wall-clock time
had reached `duration_ms`. Otherwise it is undecided
(`CLOCK_UNCERTAINTY`). The simulator's clocks have a fixed skew, so its
streams leave the requirement not exercised.

WBFT-TIMER-008 (in the uncapped branch, a timeout whose `2^r × base` is
NaN, infinite or above `2^63` in binary64 is clamped to `MAX_INT64` ns) is
decided for each round-timer arm for which `round_timeout` takes that
branch, as WBFT-TIMER-005 decides the arm: its `duration_ms` must be
9223372036854, and a live expiry of the timer before then fails. The Warn
log line is not decided. On the mainnet preset (2 s, no cap) the branch
starts at round 33, so real streams and the simulator's leave the
requirement not exercised; the `timers/round_timeout` vectors check the
branch of the inspector's model.

WBFT-TIMER-004 (`AFBT` comes from the base configuration; a transition does
not change it, even when it carries `allowedFutureBlockTime`) is decided
where the base allowance and the allowance of the transitions lead to
different results. The transitions' allowance of a height is that of the
last transition at or below it with a non-zero `allowedFutureBlockTime` (a
zero leaves the value, as for the other fields); without one, or when it
equals the base allowance, the height has no instance. Each
`PREPREPARE_ACCEPT` and `PROPOSAL_DEFERRED` of such a height is an instance
when the two allowances may judge it differently, with `now` and the
proposal's time taken as for WBFT-TIMER-030: it passes when the node's
outcome follows the base allowance and not the transitions', fails in the
reverse case, and is undecided (`CLOCK_UNCERTAINTY`) when the proposal's
time is within the scheduling bound and the margin of one of the two
limits.

WBFT-TIMER-031 (when the future timer expires, the node processes the
deferred PRE-PREPARE again and, if it accepts it, sends its PREPARE and
relays the PRE-PREPARE) is decided for each expiry of a live future timer
(`TIMER_FIRE` with `stale` false). The node processes the PRE-PREPARE as its
next input, so the step after the expiry must hold its backlog replay
(`MSG_OUTCOME` with `via` backlog and the dedup key of the deferral's
outcome, or the timer's view without one). An outcome other than `ACCEPT`
passes. An `ACCEPT` needs the node's own PREPARE broadcast and a relay of the
PRE-PREPARE (a relay `SEND` or `RELAY_TARGETS`) in that step; a missing
relay fails only in a run that records relay plans. No replay fails, and one
in a later step is undecided (`OBSERVER_SCOPE`). The simulator's
`clock_skew` scenario defers proposals and exercises it.

With the headers (`--rpc` or `--blocks`) and the chain configuration as
well, WBFT-SM-003 (a node sends no consensus message of its own while it is
not a validator): the validator set of sequence `h` is the one of the epoch
header that governs `h`. The node's own messages are its `SEND` records of a
consensus code with the cause `broadcast`, `retry` or `replay`, in the view
of the record or the one the node entered last. One instance per node, run
and sequence it sent in: it passes when the node's address is in the set and
fails otherwise; a sequence whose epoch header the headers do not give is
undecided (`MISSING_ANCESTOR`). Without headers it is `MISSING_DATA`.

With the headers and the chain configuration, WBFT-SM-086 (a header whose
seals an honest node's decision wrote has exactly `Q(V(h))` PREPARE and
COMMIT sealers, each a validator that sent that vote for `(h, Round(h))`
with digest `block_hash(h)`): one pair of instances per header variant, the
header of each given block from 1 and each head a node announced
(`NEW_HEAD`, its round and sealer lists). The count instance fails when a
list does not have `quorum_size(|V(h)|)` sealers. The members instance
fails when a sealer index is outside `V(h)`, passes when every sealer's vote
is shown, and is otherwise undecided (`OBSERVER_SCOPE`; the aggregated seal
is not verified). A vote is shown by a PREPARE or COMMIT frame of any dump
signed by the sealer for the view with that digest, by a vote the node
processed (`MSG_OUTCOME` check `PROCESS`, rows 17/18 and 20 to 22) in the
engine run in which it decided that hash in that view, or by a valid extra
seal for the view and hash (`EXTRA_SEAL` store or ignore). An unknown
`V(h)` is `MISSING_ANCESTOR`.

With the event stream, the headers and the chain configuration, WBFT-SM-047
(`decide` sets the state to Committed and then builds the seal lists from
the node's message sets, each sealer `index_of(V(h), source)`): one instance
per `FINALIZE_HANDOVER`. The decided view is the one of the `STATE` to
Committed of the step, which must come before the handover; the handover
must name that view's number and round. The message sets are the node's
processed votes of the view in the same engine run (`MSG_OUTCOME` check
`PROCESS`): the PREPAREs of rows 17/18 up to the step of the last `STATE` to
Prepared of the view, and the COMMITs of rows 20 to 22 up to the decision
step. Each sealer list must be the ascending indices of their sources in
`V(h)`. A view resumed from the write-ahead log (no `STATE` to Prepared in
the engine run) is undecided (`MISSING_DATA`), as for WBFT-SM-048.

With the same inputs, WBFT-SM-067 (the node supplies the extra seals of
`process_extra_seals` for the header of its next proposal, merged into the
head's seals): one instance per block `h + 1` of the headers that the node
built (its Coinbase) and proposed (the node accepted its own PRE-PREPARE of
that hash). Its `PrevPreparedSeal` and `PrevCommittedSeal` sealers are
compared with the sealers of the node's head `h` (its last `NEW_HEAD` of the
parent hash) and the extra seals it held for `(h, prior.round)` and the
head's hash: the valid ones it stored or kept (`EXTRA_SEAL` store or
ignore) and the votes it had stored for that view when it left sequence `h`
(the effective seals), one per source as `store_extra` keeps them. The
stream does not say when the application read them, so any record from the
node's entry into `h + 1` to its own PRE-PREPARE is a candidate. A sealer of
the head missing from the proposal fails, and so does a sealer that is
neither in the head nor among the extra seals held at the PRE-PREPARE; the
head merged with the seals held at some candidate record passes; anything
else is undecided (`OBSERVER_SCOPE`: a failed aggregation drops every extra
seal). An engine run without the node's view of `h` is undecided
(`MISSING_DATA`).

With the same inputs, WBFT-SM-026 (on entering a view the node takes the
validator set of its sequence and the proposer `calc_proposer(V(h),
last_proposer, r, policy)`): one instance per `ROUND_ENTER` of `(h, r)`.
`last_proposer` is the Coinbase of header `h - 1` (the zero address for
`h - 1 = 0`) and the policy is the `proposerPolicy` of `config_at(h)`. The
record's `proposer`, `is_proposer` and `valset_digest` must match; the
digest is the one wbft writes, `keccak256(rlp([policy, [[address,
bls_public_key], ...]]))` over `V(h)` in set order. A configuration without
a proposer policy is `MISSING_DATA`; a node whose last head `h - 1` has
another hash than the headers' block is `INCONSISTENT_INPUT`.

WBFT-TIMER-042 (the header time of a built block is
`max(Time(parent) + BP(h), unix_now())`) is decided, with the chain
configuration, for each build a node reports submitted (`BUILD_FINISHED`)
whose block some node of the input accepted as a proposal: the accepted
`PREPREPARE_ACCEPT` gives the header time and the number, the block the
nodes decided or imported at the height below gives `Time(parent)` through
an accepted proposal of it, and `unix_now()` lies between the build's
`BUILD_STARTED` and `BUILD_FINISHED`. A build whose block no node accepted
is left out, since its header is not in the input; one whose parent time is
unknown is undecided, and so is a second boundary within the clock margin.
When the wall clock was set during the build, a header time that fits either
clock passes. The wbft simulator writes no build records, so its streams do
not exercise it.

WBFT-TIMER-040 (on entering `(h, 0)` with requested round 0 the build waits
until `Time(h - 1) + BP(h)`) is decided, as WBFT-TIMER-041, from the wait of
the node's `BUILD_REQUEST` in the step of the `ROUND_ENTER`: the step's
wall-clock time is the moment of entering, and `Time(h - 1)` comes from an
accepted proposal of the block the nodes decided or imported at `h - 1`. The
wait passes within `--sched-ms` and one millisecond of the computed one
(the node reads its clock during the step and truncates to milliseconds) and
fails beyond `--margin-ms` past that. An entry whose head time no input
gives, such as the first view above genesis, is undecided.

WBFT-TIMER-043 (a proposer does not send the round-0 PRE-PREPARE of height
`h` before its wall clock reaches `Time(h - 1) + BP(h)`) is decided for
each own PRE-PREPARE broadcast in round 0, except one in a view the node
entered by the late-timeout `CATCH_UP` branch. The record carries the time
its step began and the node sends during the step: a send stamped at or
after the due time passes, and one stamped more than `--sched-ms` and
`--margin-ms` before it fails. An early send after the node requested a
build without waiting for a round >= 1 of height `h - 1` in the same run is
undecided (`OBSERVER_SCOPE`), since the reference may then propose the block
that build made. The node waits on its monotonic clock, so an early send is
undecided (`CLOCK_UNCERTAINTY`) as well when the wall clock was set back
after the node entered the view and the send is not early on the clock as it
was before.

From frame dumps (`check --frames`), chapter A-07: WBFT-NET-011 (only codes
0x12..0x15 are sent), -013 (an oversized frame disconnects), -020 (codes
0x00..0x10 other than 0x07 are discarded; codes 0x11..0x15 received with the
engine stopped are discarded while the node synchronises and disconnect the
peer otherwise, decided from the frame's `engine` and its recorded outcome),
-021 (an empty consensus payload disconnects), -023 (a key received from a
peer enters that peer's recent cache before the known-cache check: the node
leaves it out of sends to that peer and finds it on the peer's next copy,
judged after receipts that carry `dedup` while the cache cannot have
evicted the key), -024 (a consensus frame whose
key the node already knew is discarded and does not reach the core, from the
frame's `dedup` hits; a first receipt is delivered and its key is known
to the next copy, unless the cache may have evicted it or records were
lost), -027 (the same
stopped-engine rows), -028 (0x07 does not disconnect), -032 (the same key
is not sent to the same peer twice in a run, a failed write included, unless
the cache may have evicted it), -043 (a received message that ended in
`DROP_SILENT` or `IGNORE` is not relayed; relays are matched by key, so a
key that another copy got accepted for, or that is the node's own message,
passes), and -044 (the node does not close a peer's stream for a message
that ended in `IGNORE`, from the `by`, `cause` and `of` of closed `conn`
records; a close by the node with cause `invalid_signatures` before the
peer's next frame fails, one with cause `other` there is undecided, and a
dump without `by` passes). The size
is known from frames whose payload the dump holds and from frames recorded
without their payload that carry their size. Chapter A-06: WBFT-TIMER-024
(a retransmitted ROUND-CHANGE goes on the wire only to peers whose recent
cache does not hold it), from the exact cache decision and enqueue identity.
A closed cache snapshot is replayed independently at the real 40-peer and
1,024-message capacities. Legacy physical frame order cannot establish the
cache decision of an asynchronous write, so outgoing legacy retries are
undecided. Explicit suppression remains an observation of a send left out.
Chapter A-05: WBFT-SM-083 (a node does not send two PREPAREs, or two
COMMITs, with different digests for one view within one run), from the
payloads of the node's own sent frames: the signer is recovered from each
payload (relays of other validators' messages are left out), and runs are
judged apart because the property does not hold across a restart.
Also from the node's own sent frames, WBFT-SM-090 (a ROUND-CHANGE has
`prepared_round < round`, except that one from the retry timer may have
`prepared_round == round`): one instance per own ROUND-CHANGE with a
prepared pair in a run, a message sent to several peers being one. A larger
prepared round fails; an equal one fails when a frame of the message has
the cause `broadcast`, passes when its frames have the cause `retry`, and is
undecided when the run holds it only as another re-send (such as `replay`).
A ROUND-CHANGE signed in a chain-bound signing domain is left out, since
this build does not recover its signer.
WBFT-SM-087 (the ROUND-CHANGEs a node sends for one view carry one prepared
pair, with the exceptions of the requirement) is decided from the same
frames, one instance per run and view: a message without a pair before any
pair, and a pair with `prepared_round == round` whose frames have the cause
`retry`, are the exceptions; two other different pairs fail; a pair
followed by a message without one is undecided (`OBSERVER_SCOPE`), since
the bad-block rule may have removed it.
WBFT-SM-088 (a ROUND-CHANGE with a prepared pair carries the prepared
block, whose hash is the prepared digest and whose number is the
sequence, and exactly `Q` PREPAREs from different sources for the prepared
round and digest) is decided from the same frames, one instance per own
ROUND-CHANGE with a pair (a prepared round and a non-zero digest) in a run.
A broken condition fails, including a block or a justification PREPARE that
does not decode. `Q` is `quorum_size(|V(h)|)` with the headers and the chain
configuration, else the quorum of the node's `QUORUM` records of the
sequence; without either the count is undecided (`MISSING_DATA`).
WBFT-SM-084 (a PRE-PREPARE of round > 0 is signed by the proposer of its
view and satisfies `is_justified`) is decided from the same frames, one
instance per own PRE-PREPARE of round > 0 in a run. `is_justified` is
computed with the model of A-05 §11.6 over the proposal's block hash, the
message's view and the sources recovered from its justification items; a
proposal or an item that does not decode, or `is_justified` false, fails.
With the headers and the chain configuration, a signer other than
`calc_proposer(V(h), Coinbase(h - 1), r, policy)` fails and `Q` is
`quorum_size(|V(h)|)`; without them `Q` is the quorum of the node's
`QUORUM` records of the sequence, and a justified message is undecided
(`MISSING_DATA`), its proposer unknown. A justification ROUND-CHANGE whose
signer is not recovered, or, with the headers, whose recovered signer is not
in `V(h)` (a ROUND-CHANGE of a chain-bound signing domain is signed over
another payload), leaves the message undecided (`OBSERVER_SCOPE`).
WBFT-SM-062 (the receiver of a PRE-PREPARE of round > 0 applies
`is_justified` with the message's view and `Q` of its validator set, and the
sender applies it with its current view) is decided from the same frames,
with `is_justified` and `Q` as for WBFT-SM-084. Each own PRE-PREPARE of
round > 0 of a run must be justified for its view. Each received one the
node processed (outcome check `PROCESS`, rows 13 to 15) is an instance: not
justified, it fails when the node accepted it (row 15) or deferred it as a
proposal from the future (row 14), and passes when it rejected it (row
13); justified, it passes when accepted or deferred, and when rejected it
passes if an earlier check fails (with the headers, a sender other than the
view's proposer; a proposal number other than the sequence) or the node
recorded a rejection of the proposal (`--rejections`), and is undecided
otherwise (`OBSERVER_SCOPE`, or `MISSING_DATA` without the proposer).
WBFT-SM-037 (a processed PRE-PREPARE is rejected, without a state change,
at the first failing check: the sender is not the proposer, the proposal's
number is not the sequence, a round > 0 that `is_justified` rejects, the
application's validation) is decided from the same frames for each received
PRE-PREPARE the node processed (rows 13 to 15). The inspector computes the
first three checks as for WBFT-SM-084 and WBFT-SM-062; the fourth it reads
from the node's rejection records (`--rejections`, path `preprepare`), which
wbft writes only for the application's verdict. When one of the three
fails, an acceptance (row 15) or a deferral (row 14) fails, and so does a
rejection with a rejection record of the proposal between the frame's
receipt and the outcome; another rejection passes. When none fails, an
acceptance or a deferral passes, and a rejection passes with a rejection
record of the proposal in the run and is undecided (`OBSERVER_SCOPE`)
without one. A check the inspector cannot compute leaves the message
undecided. With the event stream of the run, a rejection of a directly
received message whose step records a `STATE`, a `ROUND_ENTER`, a
round-timer arm or a PREPARE the node sent fails.
WBFT-SM-054 (a processed ROUND-CHANGE with a prepared round, a prepared
block and a non-empty justification is rejected without being stored when
the block's number is not the sequence, and every other one is stored) is
decided from the same frames for each received ROUND-CHANGE the node
processed (rows 23 to 28): it passes when the node rejected (row 23)
exactly the messages the rule rejects (a block of another number, or a hash
other than the prepared digest) and stored (rows 24 to 28) the others, and
fails otherwise. The signer is not used, so a message of a chain-bound
signing domain is judged too.
With the event stream of the same run, WBFT-SM-059 (with the ROUND-CHANGEs
stored for the view and the highest prepared certificate, the proposer runs
`is_justified` and sends nothing when it fails, or a PRE-PREPARE with them
when it holds): one instance per ROUND-CHANGE outcome of row 26 or 27. The
stored ROUND-CHANGEs are rebuilt from the node's outcomes of rows 24 to 28
for the view up to that outcome, one per source, with their payloads from
the dump and `highest_prepared_*` as WBFT-SM-055 sets it; the set is
complete when the event run lost nothing, the dump dropped nothing, and the
engine run entered the sequence before. Row 26 needs the node's PRE-PREPARE
broadcast in the step, justified for its view and carrying the stored
sources and the highest certificate's PREPAREs (a difference fails with a
complete set and is undecided otherwise). Row 27 fails with a PRE-PREPARE in
the step, is undecided without a prepared block among the stored messages
(the proposal is the pending request), and with one and a complete set
fails when `is_justified` holds.
With the event stream of the same run, WBFT-SM-035 (the fields of the
PRE-PREPARE `send_preprepare` broadcasts): one instance per own PRE-PREPARE
broadcast (`SEND` with cause `broadcast`), read from its frame. Its view
must be the node's view at the send; a round-0 message has empty
justification lists; in round > 0 the justification ROUND-CHANGEs are for
the message's view with different signers, and, against the ROUND-CHANGEs
the node stored for the view up to the end of the step (rebuilt as for
WBFT-SM-059), hold each stored source's signed payload byte for byte and
the PREPAREs of the highest prepared certificate. A difference fails with a
complete rebuilt set and is undecided otherwise. Whether the proposal is the
one to send is not judged (WBFT-SM-058 is not Observable).
With the event stream of the same run, WBFT-SM-040 (the PREPARE
`broadcast_prepare` sends carries the current view, the digest of the
accepted proposal and `prepare_seal = bls_sign(seal_data(header,
uint32(round), PREPARE_SEAL))`): each own PREPARE of a run gives two
instances. Its fields: its `SEND` must be in a step with the node's
`PREPREPARE_ACCEPT`, whose view and digest it carries; its seal must have the
structure of a compressed G2 point (96 bytes, compression flag set,
infinity flag clear); and, BLS signatures being deterministic, every vote
the node signed with one digest and `uint32(round)` carries one seal, across
runs. A message the run holds only as another re-send is undecided
(`OBSERVER_SCOPE`). Its seal: the BLS signature is not verified (BLS12-381
stays outside the inspector), so this instance is always `OBSERVER_SCOPE`,
and the requirement is at best partly decided, as WBFT-HDR-014 is; do not
list it in `--require-decided`.
WBFT-SM-044 (the COMMIT `broadcast_commit` sends: the same fields with
`commit_seal` over `COMMIT_SEAL`) is decided in the same way, except that the
COMMIT's `SEND` must be in a step with the node's `STATE` to `Prepared`, and
carry that view and the digest of the view's last `PREPREPARE_ACCEPT` in the
engine run (without one, a view resumed from the write-ahead log, it is
undecided, `MISSING_DATA`). It is at best partly decided too.
With the event stream of the same run, WBFT-SM-064 (a message classified
`EXTRA_SEAL` with a target block: a PREPARE or COMMIT whose digest is not the
target's, or whose seal does not verify, is rejected, otherwise stored; any
other code is rejected): one instance per outcome of rows 9 to 12. The
inspector selects the target as WBFT-SM-063 says (in `AcceptRequest` the
proposal the node last accepted in an earlier sequence, else the one it
accepted for its current view); a different target in the node's
`EXTRA_SEAL` record is undecided (`INCONSISTENT_INPUT`). Another code must be
rejected (row 12), a digest other than the target's must be rejected (row
9); a digest of the target kept (rows 10, 11) passes, with a second
instance for its seal that is always `OBSERVER_SCOPE`, and one rejected
(row 9, the node found the seal invalid) is `OBSERVER_SCOPE`: the BLS
signature is not verified. It is at best partly decided.
With the event stream of the same run, WBFT-SM-053 (the fields of the
ROUND-CHANGE `broadcast_round_change` sends): one instance per own
ROUND-CHANGE a run sends with cause `broadcast` or `retry`, read from the
frame of its `payload_sha256`. The sequence must be that of the node's view;
the round the one the step's cause sets (as for WBFT-SM-089: the round
entered by the F+1 rule, `r + 1` after a failed finalize or a round-timer
expiry of round `r`, the target round of an expired retry timer; another
step is undecided); the pair that of the node's last transition to Prepared
in the sequence and engine run, with the digest it accepted; and, with a
pair, the justification PREPAREs of that pair from exactly the sources whose
PREPAREs it stored up to Prepared. A pair the node had but the message lacks
is undecided (`OBSERVER_SCOPE`; the bad-block rule may remove it), and so is
the pair of a view resumed from the write-ahead log (`MISSING_DATA`).
With the event stream of the same run, WBFT-TIMER-011 (a `start_new_round`
that does not change the view touches no timer) is decided from the dump's
scheduler trace: one instance per `scheduler_step` with `input_kind`
`new_head` whose step has no `ROUND_ENTER` (the core writes no record for a
NewHead it ignores). It fails when the step has a timer operation of the
core (`timer_operation` with source `core`, action `arm`, `replace` or
`cancel`, output > 0) or a `TIMER_ARM` or `TIMER_CANCEL` record, and passes
otherwise; a damaged or incomplete trace, a run without its event stream and
an event run that lost records are undecided (`MISSING_DATA`). The
simulator's NewHead steps all enter a view, so its runs do not exercise it.
With the event stream of the same run, WBFT-SM-085 (a PRE-PREPARE a node
sends has `proposal.number == sequence`, and its PREPAREs and COMMITs for a
view carry the hash of the proposal it accepted for that view): one instance
per own message of a run. A PRE-PREPARE passes when the number of its
proposal header is its sequence. A vote passes when its digest is the
`digest` of a `PREPREPARE_ACCEPT` of its view in the run, and fails
otherwise when a frame of the message has the cause `broadcast`; a vote the
run holds only as another re-send, or one of a dump without send causes, is
undecided (`OBSERVER_SCOPE`), since it may have been signed in an earlier
run. A vote whose view has no `PREPREPARE_ACCEPT` in the run (such as a view
restored from the write-ahead log), or whose dump run has no event run, is
undecided (`MISSING_DATA`).
With the event stream of the same run, chapter A-10: WBFT-SEC-041 (a
node that receives two valid signatures of one validator on different
digests for one view reports it), the cross-check of the node's EVIDENCE
records with its received PRE-PREPARE, PREPARE and COMMIT frames: a pair
without EVIDENCE fails while the node was at that sequence or next to it,
and an EVIDENCE whose two messages the dump does not hold is undecided
(INCONSISTENT_INPUT).
The supplemental `sec.prepare_justification_pairs` observer also reads PREPARE
signatures inside ROUND-CHANGE and PRE-PREPARE justifications. It keeps the
first representative pair with different digests when at least one vote is
nested, per capture input, node, run, full view and signer. Two original
container pointers and the signatures, digests and byte identities are kept
in `Actual` with schema `wbft-prepare-justification-observation/1`.
This is an inspector observation, emitted as `CANNOT_DECIDE/OBSERVER_SCOPE`;
it does not decide whether the node recorded EVIDENCE. An existing pass and
such an observation therefore remain partly decided. The original node
EVIDENCE checker and the node's execution history are unchanged.
`cryptographic_candidate` means only that the signatures recover;
`node_membership_observed` additionally requires separate, unique matching
node recovery outcomes for both votes. Neither establishes independent
chain authority or a particular physical delivery. Missing or ambiguous
outcomes remain unbound, and the absence of a pair is not a safety pass.
Declared unsupported signing profiles retain the original input rejection;
their declaration is never removed to recover with legacy rules.
`--checks sec.prepare_justification_pairs` selects the related public
requirement and keeps its primary checker active. When that checker lacks
events, the report preserves its missing-data status alongside the observer's
candidate data. The observer has a separate registry and can only emit
`CANNOT_DECIDE`; it cannot become a requirement's primary checker.
Also with the event stream, chapter A-10: WBFT-SEC-081 (after a node
records a block at height h as bad, it sends no PREPARE or COMMIT for it
at h). The bad blocks are the node's `IMPORT_FAIL` records with
`recorded_bad`. A vote for one sent after its record fails, in any later
run too, when the node also accepted the proposal of the vote's view after
the record. A bad block is undecided when the dump has no record after it,
or lost records, when the vote came after ten higher bad blocks were
recorded (the reference keeps ten, so the record may have been dropped),
and when the node had accepted the proposal before the record: an import
slower than the round timer can fail between the two.
`recorded_bad` says that the application holds a bad-block record of the
block. A wbft node before commit 0fde65e took it from the class of the error
instead when a finalization failed (path `sealed_locally`): an invalid block
counted as recorded also when the application kept no record, and a temporary
failure did not count when it left one. In a stream of such a node a verdict
of WBFT-SEC-081 or WBFT-HDR-061 that rests on a `sealed_locally` record has
to be compared with the application's own record; the records of the other
paths come from the application.
With the node's rejections (`--rejections`), chapter A-09: WBFT-APP-051
(a node sends no PREPARE for a proposal the application found invalid):
each received PRE-PREPARE of a rejected block whose outcome is row 13 of
the outcome table fails when the node then sent its own PREPARE for that
view and block before accepting a later copy, and passes otherwise. The
node's own rejected proposal has no received frame (it is delivered to the
node without one), so its sent PRE-PREPARE is judged instead: it fails when
the run holds the node's PREPARE for that view and block. A rejection
record names no view, and a correct node can vote for a block and reject it
when it is proposed again (its import failed in between), so this needs
more rejection records of the block than its other PRE-PREPAREs explain;
otherwise it is undecided (OBSERVER_SCOPE). When the dump lost records, a
PREPARE fails nothing (MISSING_DATA). A
rejection stamped within a run whose dump holds no such PRE-PREPARE is
undecided (INCONSISTENT_INPUT). That the round then ends by timeout is
not decided.
With the same input, chapter A-08: WBFT-HDR-060 (a node verifies a
proposal with the steps P1-P7 in order and takes the first failing step
as the result), for the proposals the inspector finds invalid itself: it
applies the header steps that need nothing but the proposal header (H3,
H4, H5, H7, H13, H16) and, with the chain id of `--chain-config`, H18
(the randao reveal recovers to the proposal's Coinbase). For a proposal failing step S, the node fails the
requirement when it accepted the proposal or recorded a rejection at a
step after S, and passes when it recorded one at S or before; without a
rejection record the proposal is undecided (it may have failed the
message checks first).
With the event stream as well, WBFT-HDR-061 (a node rejects a proposal
whose hash it recorded as a bad block, at P2, before any check but the
type check). The bad blocks are the node's `IMPORT_FAIL` records with
`recorded_bad`. Each PRE-PREPARE of such a block that the node received
after the record, or proposed itself, fails when the node accepted it after
the record or rejected it at a step after P2. It passes when the node
rejected it at P1 or P2. A proposal of a view that the node had accepted
before the record is left out. So is a proposal after ten higher bad blocks
were recorded, since the record may have been dropped.
From the event stream alone, chapter A-09: WBFT-APP-100 (after a finalized
block fails import, consensus does not decide it again at the same height
and goes on through a ROUND-CHANGE started by its round timer). The
failure is an `IMPORT_FAIL` with path `sealed_locally` or a
`COMMIT_RESULT` with `ok` false. It fails when the node had recorded the block
as bad (`recorded_bad`), accepted its proposal after that and decided it again
(`FINALIZE_HANDOVER`). It also fails when the next round of the height is
entered with cause `finalize_fail`. It passes when that round comes by
`timeout` or `f_plus_one`, or when the height ends before. A second decision
is undecided when the node had no bad-block record of the block (a failure of
the node, not of the block, leaves none), or had accepted the proposal before
the record (an import slower than the round timer). A block that was recorded
as bad and became the head without a second decision is undecided too.

`wbft-inspector catalog list` prints the current state.

Some checkers cannot see everything from an event stream: a relay is recorded
only when a target is left after target filtering, and the stream carries no
validator set, so a missing own message is a failure only on a node that was
seen to send in that sequence in the same node's writer run. A reused run ID
on another node does not provide membership evidence. Unproven membership
leaves the instance `CANNOT_DECIDE` (`OBSERVER_SCOPE`). Self-delivery pairing
ends at `ENGINE_STOP`; a later engine's receive outcome cannot prove delivery
of a discarded scheduled message. The stopped send remains `CANNOT_DECIDE`
(`NOT_EXERCISED`).

## Development

```sh
make test                                # vet and unit tests (race detector)
make lint                                # golangci-lint, dependency check
make catalog-check vectors WBFT_SPEC_DIR=../wbft-spec
make e2e WBFT_SPEC_DIR=../wbft-spec      # needs cgo
```

The unit tests use two event streams written by the wbft simulator
(`testdata/events`) and change single records to show that each checker
fails on the change it is meant to catch. `test/e2e` is a separate module
that pins a wbft version: it runs every scenario of the simulator's bundle,
checks the event streams of all nodes (no requirement may fail, every report
must follow the schema), and runs every public vector against the wbft
adapter. `WBFT_E2E_SEEDS` sets the number of seeds per scenario.
`make e2e` runs two parts that CI runs as separate jobs:
`make e2e-node-options` runs the bundle once per wbft node option, which
includes the export of the journal of every node and the check of its dump,
and `make e2e-without-node-options` runs every other end-to-end test.

## License

`wbft-inspector` is licensed under the GNU Lesser General Public License,
version 3 or (at your option) any later version (SPDX: `LGPL-3.0-or-later`,
[LICENSE](LICENSE)). The LGPL supplements the GNU General Public License
v3.0 ([COPYING](COPYING)).

Header validation on 2026-10-13 used the public testnet range
22044761..22144760 and real G7 nodes. The implemented seven content checks
passed, signature recovery was partly decided, and six other selected P0
checks were not run. This is a header input milestone, not completion of
the full P0 specification or its state/aggregate-signature checks.

## Legacy G7 log observations

`check --log-profile profiles/gstable@740526d03.json --logs NODE=FILE ...`
reads the generated public A-13 profile without importing the consensus
engine. Use `--log-from` and `--log-to` for an inclusive RFC3339 window;
original complete-file SHA256 and line numbers are retained. The reader
streams bounded lines and retains at most 200,000 selected events.
Declared log network identity uses `--log-chain-id` and
`--log-genesis-hash` together; it is metadata, not an authenticated chain
claim. Nodes may be stable labels; observed addresses remain separate.

Full heights/rounds, engine boundaries, codes, positive timer/F+1 causes
and prior engine-start context are preserved. No step, monotonic clock,
complete coverage or wire success is invented. Payload/data/arbitrary
errors are not retained by this adapter. Unknown phrases/malformed lines
produce counts without echoing their bytes. Positive round-change and
engine-restart observations have capped input/line pointers and full counts.

A real original seven-file G7 report retained 38,302 scenario records,
12 observation groups (32 round changes, four engine restarts), 68 source
pointers and no parse errors. Existing requirements remained 33 undecided
and 32 not run because legacy logs do not prove complete event coverage.
The report passes the report schema. Full I2 checker coverage is pending.

### Source-pinned transport capture

`tools/tapbuild/overlay.py` adds opt-in wire-frame capture to an isolated,
source-pinned node checkout through a Go build overlay. It records original
protocol bytes, explicit write results, and stream lifecycle in the R-01
format without editing the source checkout. The inspector accepts optional
`write_result` on outgoing frames and refuses contradictory success/error
evidence. Old captures with no explicit result retain their original meaning.

See [the capture tool instructions](tools/tapbuild/README.md). Wire capture
does not establish engine outcomes, delivery coverage, paired stream order,
or tapped-versus-original block-hash/round-distribution equivalence.

Runtime sidecars are separate from R-01 wire files. Use
`wbft-inspector observations verify observations-RUN.jsonl` to read their
closed scalar configuration and exact operation ID boundaries. The reader
refuses duplicate keys, unknown or null fields, changed identities, duplicate
operations, reversed call intervals, and inconsistent dropped counts. Missing
boundaries remain unavailable; exit 2 means capture evidence is incomplete.
Output preserves original one-based lines, integer strings for call identities
and durations, and recorded return paths. A complete capture does not establish
a complete runtime model, remote delivery, or application request completion.

### Measured timer cancellation sources

Current R01 exports can include `scheduler_trace`, `timer_operation` and
`scheduler_step`. The declaration counts the complete available operation
and step snapshot; `own_input` also serves as its original step witness.
Every source retains its raw journal sequence, segment and byte offset.
The declaration's zero/epoch clock is explicitly unavailable, not measured.
Operation counters and nanosecond bounds use canonical decimal strings.

The cancellation checkers bind event node/run, engine/step, timer kind,
generation, full view and duration to the measured arm, queue insertion,
cancellation request and new round arm. Mutex sequence is global within the
writer run across engine lifecycles; file order is not operation order.
Lifecycle records can name the last completed step. A WAL replay step without
entry measurements cannot provide a guessed operation clock.

A complete source that shows the same expiry queued before cancellation can
prove a missing cancel event is expected. A timer still active at the round
arm fails. Deadline passage and a later FIRE alone prove neither condition;
without measured source or an explicit cancellation, the result is
`CANNOT_DECIDE` (`OBSERVER_SCOPE`). Damaged, conflicting, truncated or
unbound sources cannot prove a pass. Raw coordinate authentication remains
a separate audit against retained journal bytes.


### Measured cache decisions and queued writes

R01 exports can include `cache_trace`, `cache_instance` and `cache_operation`.
A node that also records scheduler sources places `cache_trace` metadata on
its existing `scheduler_trace` declaration row: both originate from one raw
segment record and retain that single original sequence. The snapshot closes
the available instance and operation counts and marks incomplete context.
Only empty-instance declarations initialize a cache. Engine changes or peer
reconnection do not fabricate a reset.

Each operation preserves its mutex-local instance and sequence, code, key,
payload hash, pre-operation hits, actual candidate set, targets and suppressed
peers. The inspector replays both LRU levels independently; file order, frame
time and a recent peer/key match are not substitutes for decision order.
Outgoing `send_attempt` metadata binds a queued frame to its own original
`cache_decision` source sequence, segment and offset. An observer replacement,
legacy adapter, missing source or reused/conflicting identity cannot provide
that proof. Metadata integers remain canonical decimal strings, including
values beyond JavaScript's exact numeric range.

A retry selected while the key was absent passes even when its physical write
is recorded after a later suppression. A successful write of an exact decision
whose recent cache held the key fails. An unsuccessful write that does not
establish a complete frame stays undecided; `not_attached` records no write.
Gap or inconsistent cache context cannot prove a pass. Every decided instance
retains separate frame and cache-operation evidence pointers. Raw coordinate
authentication remains a separate audit against retained journal bytes; the
metadata alone does not prove peer delivery or authenticate unavailable bytes.

### Independently recorded downloader notifications

`check --sync-observations FILE` reads a `wbft-sync-notifications/1` JSON Lines
file, separately from canonical events and R01 control records. Repeat the
option for multiple sources. The report retains each file's SHA-256 and line
count as a structured log input, without assigning it a legacy log profile.
The `sync_notification_source` observation points to its original header and,
when retained, footer. It describes source coverage and emits no policy verdict.

The reader preserves process node/run identity, notification order, available
posting times and exact decimal completion-header numbers. It rejects duplicate
or unknown fields, missing booleans, malformed hashes, impossible counts and
contradictory completeness claims. A missing footer or final line terminator
remains incomplete. Wall-clock regression does not reorder notifications, and
an unavailable clock is never reconstructed from consensus event positions.

A complete file is still not external producer authentication. Matching its
notifications to a core request requires separate exact process identity,
request/processing coverage and original canonical event evidence. It cannot
turn a requirement without a checker into a pass, repair lost journal records,
or establish an absent downloader branch.

### Downloader core lifecycle policy

`sync.downloader_core` checks SNET-SYNC-030 from three sources of the same
validator process: canonical events (`--events`), recorded control requests and
handling (`--frames`), and typed notifications (`--sync-observations`). Each
notification must have one uniquely matched request and processing operation.
Completion numbers and hashes must also occur in that process's canonical
`NEW_HEAD` records. Posting time never supplies an event boundary.

Actual control calls use next-sequence ranges `[before, after)` and measured
running states. The checker independently follows canonical engine starts and
stops. A later sync's observed stop after the first successful sync is a failure;
unattributed lifecycle changes, failed control calls and insufficient source
coverage stay undecided. A no-call handling has no inferred event range.

Missing, coalesced, repeated or reordered handling cannot prove a pass, even
when notification and operation counts are equal. Neither can a sync that is
still open when the process stops. Two control calls fail in such a source
too: a start while handling the start notification of a sync before the first
successful one, when the record shows that it came before the end of that
sync, and a stop while handling the start notification of a later sync. Each
needs its exact request and the one canonical engine record of its kind in the
range of the call. A node with `limit_first_sync_stop` makes such a start on
purpose, and one with `pause_on_resync` such a stop, so these failures are
undecided (`NOT_IN_BUILD`) on a node that declares the option.

A request can be recorded any time after its notification, so its position
does not show whether a call came before or after that notification, and a
handling can act on a later notification than the one it names. Before the
first successful sync, a start while handling a start notification therefore
fails only when no end of that sync was notified in the process, or when the
sync succeeded with a head that the core did not have yet: the first
`ROUND_ENTER` record of that engine run enters a height that is not above the
head of the completion, and no `NEW_HEAD` record before the start has the
number of that head or a higher one. The end of a failed sync names no head,
so such a start stays undecided. In the same way, a stop while handling the
end of a failed sync fails only when no other sync was notified afterwards.
These rules apply to one handling for each notification as well. A stop after
the first successful sync needs no such evidence: its notification came after
the success, and the handling after its notification.

Failed initial syncs, the
first successful sync and a subsequent cycle must all be exercised for complete
branch coverage; absent branches remain `NOT_EXERCISED`. A process with no
validator downloader cycle also stays undecided. Structured source coverage
and original input hashes do not authenticate an external producer.

## Reconstructed step review

```sh
wbft-inspector reconstruction --packet review.json --sha256 EXPECTED_SHA256
```

The input is a bounded `wbft-reconstruction-review/1` packet containing one
WBFT observable state/action comparison, its source fingerprints and its
original processing coordinates. The reader rejects duplicate or unknown
fields, paths, raw payloads, inconsistent source domains and truncated or
oversized documents. Full decimal heights, rounds and clocks remain strings.
Reconstructed ordinals, physical source sequences and storage positions stay
separate; timer generations remain explicitly derived.

Exit 0 means the packet structure was validated and, when `--sha256` is given,
its bytes match that independently supplied checksum. Output uses
`wbft-reconstruction-review-validation/1`. It retains partial or unapplied
steps and labels the specification verdict `not_evaluated`. A parent result
hash alone does not verify the selected record, and packet validation does not
authenticate source truth. Use the original logs, frames and headers with
`check` for requirements whose evidence is available.

The standard-library-only reader is independent of the comparison producer.
The versioned contract is [schema/reconstruction-review-v1.md](schema/reconstruction-review-v1.md).


Local prepared-candidate checks use the rejection path `local_reproposal`.
The reader retains this origin separately from `preprepare`; a local record
is not evidence that a peer PRE-PREPARE or physical frame was received.
Checks that require received-proposal rejections keep their existing scope.
The `round_proposal` timer and its snapshot-unavailable health condition
are local observations, without implying execution or network validity.
The same holds for the `validator_start` timer of a node that waits for the
validator set of its next height (`defer_validator_start`).


For an explicit positive `consensusRules.blsRandao` activation, the canonical
header reader selects the reveal format from a matching parent's full successor
height. It checks the active wire length and retains the independent structural
predicates. BLS signature validity is `CANNOT_DECIDE` until an independent BLS
verifier and registered proposer key are supplied. It never treats a 96-byte
reveal as an ECDSA recovery failure or reports its signature as verified. A
frame-only observation with a declared activation lacks this parent context;
its first-failure checker retains other checks without applying legacy recovery.
Missing or null activation keeps the existing ECDSA checks. Standard-library-only
dependencies and the separate node-key observer-scope limitation are preserved.

## Current-view retry policy observations

A `NODE_START` declaration named `round_change_retry` changes the interpretation
of retry spacing and current-own recent-cache exceptions. The affected timer
and retransmission instances are gated by their exact input, node and run
before PASS or FAIL is retained. Event/frame labels alone cannot establish
timer generation, signing/WAL ownership or the explicit backoff bound, so this
build reports CANNOT_DECIDE for those cases. Unrelated rules and disabled runs
keep their original verdicts. Another run of the same address cannot inherit
this policy through the node-wide optional-behavior summary.

For externally supplied frame metadata, `round_change_retry` is a declaration
marker and `round_change_retry_source` indicates retained retry provenance. A
marker does not authorize a send or prove consistency. A retry source without
a declaration in the same input/node/run remains missing data, and conflicting
declarations remain inconsistent input. Existing legacy frame inputs retain
their original rules. New retry journals must be checked with a compatible
original-source checker; unsupported event observations do not replace that
validation.

If another input identifies the same node/run as using this policy, an unmarked
input remains missing data rather than inheriting that declaration or silently
assuming a legacy policy. An explicit disabled declaration in its own event
input retains the existing disabled-run verdict.

### Original receive failure source reports

`wbft-inspector receive-failures --checker /absolute/wbft-journal
--checker-sha256 SHA256 --journal DIR --source-limits FILE` invokes the
explicit WBFT journal checker against original closed input. `--timeout`
defaults to 2m and may not exceed 10m. Obtain the expected SHA256 from the
checker build you selected; matching it identifies that executable and does
not endorse its implementation. The executable must identify its Go build
path as the WBFT journal command. No shell command is interpreted.

The result is a conditional implementation source report, separate from an
inspector conformance verdict. Executed checks, verified failures, cache
lookups and consumed cached failures remain separate. The adapter validates
the complete current JSON contract, bounds output to 1 MiB, and requires
matching checker exit/status (0 consistent, 69 unavailable, 1 inconsistent).
Missing or malformed output, checker identity mismatch, timeout and invalid
input return 69 without exposing operator paths. Physical or schedule
certification is unavailable. The checker requires explicit positive finite
inspection limits; record decoding and byte inspection are not heap bounds.
This command does not convert new source records to R-01, acceptance, signer
calls, or executed checks and does not enable functional replay.

### Chain-bound signing source scope

The naked R-01 message decoder uses the legacy outer-signature interpretation;
it has no chain-domain or membership authority. R01 cannot preserve a selected
chain signing domain. A dump declaring `signing_profile` or
`round_change_domain`, including an empty or unknown declaration, is refused
as unsupported before any prefix is supplied to conformance checkers. The
frame command returns unavailable (exit 69), rather than reporting a legacy
signer for that input. Keep original journals or original-segment bundles.

The dedicated original receive-failure adapter preserves the checker's
`unsupported_source_profile` unavailable result and its zero/default nested
source report. It validates executable identity, before/after checksums,
status/exit and the finite JSON contract; it does not reconstruct missing
signing context or certify physical/full-runtime restoration. Supplying a
chain-config file alone does not add a signing domain to a naked frame dump.
