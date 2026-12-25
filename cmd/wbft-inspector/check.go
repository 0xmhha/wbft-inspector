package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/0xmhha/wbft-inspector/internal/buildinfo"
	"github.com/0xmhha/wbft-inspector/internal/catalog"
	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/evidence"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/headers"
	"github.com/0xmhha/wbft-inspector/internal/logs"
	"github.com/0xmhha/wbft-inspector/internal/rejections"
	"github.com/0xmhha/wbft-inspector/internal/report"
	"github.com/0xmhha/wbft-inspector/internal/rpc"
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
	"github.com/0xmhha/wbft-inspector/internal/syncobs"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

const checkUsage = `Usage: wbft-inspector check [--rpc URL --from N --to M --chain-config FILE]
       [--blocks DIR | --header-cache DIR --offline] [header flags]
       [--events PATH ...] [--frames DIR ...] [--sync-observations FILE ...]
       [--logs NODE=PATH ... --log-profile FILE] [--rejections NODE=PATH ...] [flags]

Decides the requirements of the checker catalog from consensus event
streams (JSON Lines, one event per line; a directory stands for its *.jsonl
files) and frame dumps in the R-01 format (frames-<run>.jsonl and payloads/)
and writes the report. For a node without an event stream, --logs gives its
JSON log file, read through the implementation profile of --log-profile
(wbft-log-profile/1). Only checkers that use no monotonic time judge a log
run, and only a log that shows both consensus modules at trace from its
start; other log runs are CANNOT_DECIDE (NEEDS_NODE_FEATURE or LOG_LEVEL).
--rejections gives a node's rejected blocks and proposals (R-09), read with
its frame dump. Requirements whose checker needs an input that
was not given are CANNOT_DECIDE (MISSING_DATA); requirements without a
checker in this build are NOT_RUN; requirement IDs this build does not know
are CANNOT_DECIDE (NOT_IN_BUILD). A failure on a node that declares a
behaviour this build does not know is CANNOT_DECIDE (NOT_IN_BUILD) as well,
listed as an undecided_failure observation, and gives exit code 2 when its
severity is one of --fail-on.

Flags:
`

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("check", stderr)
	var evPaths multi
	fs.Var(&evPaths, "events", "event stream file or directory (repeatable)")
	var logPaths multi
	fs.Var(&logPaths, "logs", "NODE=PATH: a JSON log file of node identifier NODE (repeatable; needs --log-profile)")
	logProfile := fs.String("log-profile", "", "implementation profile of the logs (wbft-log-profile/1, e.g. from wbft-logprofile)")
	logFrom := fs.String("log-from", "", "inclusive RFC3339 legacy log window start (original hashes/lines retained)")
	logTo := fs.String("log-to", "", "inclusive RFC3339 legacy log window end")
	logChain := fs.String("log-chain-id", "", "declared decimal chain ID of log inputs (needs log-genesis-hash)")
	logGenesis := fs.String("log-genesis-hash", "", "declared genesis hash of log inputs (needs log-chain-id)")
	var framePaths multi
	fs.Var(&framePaths, "frames", "frame dump directory in the R-01 format (repeatable); format problems are reported as errors")
	var syncPaths multi
	fs.Var(&syncPaths, "sync-observations", "typed downloader notification file (wbft-sync-notifications/1; repeatable); source coverage is not a policy verdict")
	var rejPaths multi
	fs.Var(&rejPaths, "rejections", "NODE=PATH: the rejected blocks and proposals of the node with address NODE: a wbft_rejections response, JSON Lines records or the node's rejections directory (repeatable)")
	headerRPC := fs.String("rpc", "", "header JSON-RPC endpoint")
	headerBlocks := fs.String("blocks", "", "block RLP directory (zero-padded indices)")
	headerCache := fs.String("header-cache", "", "header-only RLP cache directory; repeat without RPC using --offline")
	headerOffline := fs.Bool("offline", false, "read header cache or blocks without network")
	headerFrom := fs.String("from", "", "first decimal canonical header index")
	headerTo := fs.String("to", "", "last decimal canonical header index")
	headerNode := fs.String("header-node", "rpc", "label of the node providing header copies")
	headerName := fs.String("network-name", "", "display name of the header network")
	headerRate := fs.Float64("rate", 5, "header RPC batches per second, at most 5")
	chainCfg := fs.String("chain-config", "", "genesis file or chain configuration (anzeon.wbft, transitions, chainId) for timer durations and the randao reveal of proposals")
	checks := fs.String("checks", "", "comma-separated selection: requirement IDs, priorities (P0, P1, P2, V) or checker-name globs (e.g. timer.*); default: the whole catalog")
	requireDecided := fs.String("require-decided", "", "file of requirement IDs that must be decided (PASS or FAIL); otherwise exit 2, with the undecided instances named")
	minCoverage := fs.Float64("min-coverage", 0, "lower bound of passed/instances for partly decided results; otherwise exit 2")
	failOn := fs.String("fail-on", "critical,high,medium", "severities whose FAIL gives exit code 1")
	clockModel := fs.String("clock-model", "shared-host", "clock model of the nodes: shared-host, ntp or unknown")
	skew := fs.Float64("clock-skew-ms", 0, "upper bound of the clock skew between nodes (ms)")
	sched := fs.Float64("sched-ms", 100, "upper bound of timer callback and event loop delay (ms)")
	margin := fs.Float64("margin-ms", 100, "margin beyond the tolerance band before a timing FAIL (ms)")
	outPath := fs.String("out", "", "report file (default: standard output)")
	fs.Usage = func() { fmt.Fprint(stderr, checkUsage); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil {
		return report.ExitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "check: unexpected arguments %v\n", fs.Args())
		return report.ExitUsage
	}
	switch *clockModel {
	case "shared-host", "ntp", "unknown":
	default:
		fmt.Fprintf(stderr, "check: unknown clock model %q\n", *clockModel)
		return report.ExitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	started := time.Now().UTC()
	rep := &report.Report{Schema: report.SchemaID}
	if (*logChain == "") != (*logGenesis == "") {
		fmt.Fprintln(stderr, "check: log network identity needs both fields")
		return report.ExitUsage
	}
	if *logChain != "" {
		if !regexp.MustCompile(`^(0|[1-9][0-9]{0,155})$`).MatchString(*logChain) || !regexp.MustCompile(`^0x[0-9a-fA-F]{64}$`).MatchString(*logGenesis) {
			fmt.Fprintln(stderr, "check: invalid log network identity")
			return report.ExitUsage
		}
		rep.Run.Network = &report.Network{Name: *headerName, ChainID: *logChain, GenesisHash: strings.ToLower(*logGenesis)}
	}
	exit := report.ExitOK

	// Inputs.
	in := &check.Inputs{Given: map[check.Kind]bool{},
		Clock: check.Clock{Model: *clockModel, SkewMs: *skew, SchedMs: *sched, Margin: *margin}, CountPassed: true}
	var idParts []string
	files, err := events.Expand(evPaths)
	if err != nil {
		rep.Errors = append(rep.Errors, report.Error{Message: "events: " + err.Error()})
		exit = report.ExitNoInput
	}
	if len(files) > 0 {
		set, err := events.Load(files)
		if err != nil {
			rep.Errors = append(rep.Errors, report.Error{Message: "events: " + err.Error()})
			exit = report.ExitNoInput
		} else {
			in.Events = set
			in.Given[check.Events] = true
			for _, x := range set.Inputs {
				ri := report.Input{ID: x.ID, Kind: "events", Path: x.Path, SHA256: x.SHA256, Records: x.Records}
				if len(x.Nodes) == 1 {
					ri.Node = x.Nodes[0]
				}
				if x.FirstWall != "" {
					ri.TimeRange = &report.TimeRange{First: x.FirstWall, Last: x.LastWall}
				}
				rep.Run.Inputs = append(rep.Run.Inputs, ri)
				idParts = append(idParts, x.SHA256)
			}
			for _, m := range set.Errors {
				rep.Errors = append(rep.Errors, report.Error{Message: m})
			}
			var unknown []string
			for k := range set.UnknownKinds {
				unknown = append(unknown, k)
			}
			sort.Strings(unknown)
			for _, k := range unknown {
				rep.Errors = append(rep.Errors, report.Error{Message: fmt.Sprintf("event kind %s (%d records) is not known to this build; its records were not interpreted", k, set.UnknownKinds[k])})
			}
			rep.Run.Nodes = nodesOf(set)
		}
	}
	if len(logPaths) > 0 {
		if *logProfile == "" {
			fmt.Fprintln(stderr, "check: --logs needs --log-profile")
			return report.ExitUsage
		}
		var lfs []logs.File
		for _, a := range logPaths {
			node, p, ok := strings.Cut(a, "=")
			if !ok || node == "" || p == "" {
				fmt.Fprintf(stderr, "check: --logs %q is not NODE=PATH\n", a)
				return report.ExitUsage
			}
			lfs = append(lfs, logs.File{Node: strings.ToLower(node), Path: p})
		}
		prof, err := logs.LoadProfile(*logProfile)
		var set *events.Set
		if err == nil {
			var window logs.Window
			if (*logFrom == "") != (*logTo == "") {
				fmt.Fprintln(stderr, "check: log-from/log-to must be supplied together")
				return report.ExitUsage
			}
			if *logFrom != "" {
				var e1, e2 error
				window.From, e1 = time.Parse(time.RFC3339Nano, *logFrom)
				window.To, e2 = time.Parse(time.RFC3339Nano, *logTo)
				if e1 != nil || e2 != nil || window.To.Before(window.From) {
					fmt.Fprintln(stderr, "check: invalid log window")
					return report.ExitUsage
				}
				idParts = append(idParts, *logFrom, *logTo)
				if rep.Run.Options == nil {
					rep.Run.Options = map[string]any{}
				}
				rep.Run.Options["log_from"], rep.Run.Options["log_to"] = *logFrom, *logTo
			}
			set, err = logs.LoadWindow(ctx, prof, lfs, window)
		}
		if err != nil {
			rep.Errors = append(rep.Errors, report.Error{Message: "logs: " + err.Error()})
			exit = report.ExitNoInput
		} else {
			for _, x := range set.Inputs {
				ri := report.Input{ID: x.ID, Kind: "log", Path: x.Path, SHA256: x.SHA256, Records: x.Records, Profile: prof.ID}
				if len(x.Nodes) == 1 {
					ri.Node = x.Nodes[0]
				}
				if x.FirstWall != "" {
					ri.TimeRange = &report.TimeRange{First: x.FirstWall, Last: x.LastWall}
				}
				rep.Run.Inputs = append(rep.Run.Inputs, ri)
				idParts = append(idParts, x.SHA256)
			}
			for _, m := range set.Errors {
				rep.Errors = append(rep.Errors, report.Error{Message: m})
			}
			if in.Events == nil {
				in.Events = set
			} else {
				in.Events.Merge(set)
			}
			in.Given[check.Events] = true
			rep.Run.Nodes = nodesOf(in.Events)
			if prof.ID == "gstable@740526d03" {
				rep.Observations = append(rep.Observations, logs.Observations(set)...)
			}
		}
	}
	for _, dir := range framePaths {
		d, err := frames.Load(dir)
		if err != nil {
			rep.Errors = append(rep.Errors, report.Error{Message: "frames: " + err.Error()})
			exit = report.ExitNoInput
			continue
		}
		id := fmt.Sprintf("in-%d", len(rep.Run.Inputs)+1)
		d.SetInput(id)
		in.Frames = append(in.Frames, d)
		in.Given[check.Frames] = true
		h := sha256.New()
		for _, name := range d.Files {
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err == nil {
				h.Write(b)
			}
		}
		sum := hex.EncodeToString(h.Sum(nil))
		ri := report.Input{ID: id, Kind: "frames", Path: dir, SHA256: sum, Records: len(d.Records)}
		if nodes := frameNodes(d); len(nodes) == 1 {
			ri.Node = nodes[0]
		}
		rep.Run.Inputs = append(rep.Run.Inputs, ri)
		idParts = append(idParts, sum)
		for _, p := range d.Validated().Problems {
			rep.Errors = append(rep.Errors, report.Error{Message: "frames " + dir + ": " + p})
		}
	}
	for _, path := range syncPaths {
		source, err := syncobs.Load(path)
		if err != nil {
			rep.Errors = append(rep.Errors, report.Error{Message: "sync observations: " + err.Error()})
			exit = report.ExitNoInput
			continue
		}
		source.Input = fmt.Sprintf("in-%d", len(rep.Run.Inputs)+1)
		in.SyncObservations = append(in.SyncObservations, source)
		in.Given[check.SyncObservations] = true
		rep.Run.Inputs = append(rep.Run.Inputs, report.Input{ID: source.Input, Kind: "log", Node: source.Header.Node, Path: path, SHA256: source.SHA256, Records: source.Lines})
		idParts = append(idParts, source.SHA256)
		pointers := []evidence.Pointer{source.Pointer(1)}
		if source.Footer != nil {
			pointers = append(pointers, source.Pointer(source.FooterLine))
		}
		rep.Observations = append(rep.Observations, report.Observation{ID: fmt.Sprintf("OBS-%04d", len(rep.Observations)+1), Kind: "sync_notification_source", Imp: []string{}, Checker: "source.sync_notifications", Node: source.Header.Node, Count: len(source.Notifications), Evidence: pointers, Note: fmt.Sprintf("Format %s; retained source complete: %t. This describes source coverage, not a consensus-policy verdict or external producer authentication.", syncobs.Format, source.Complete)})
	}
	for _, a := range rejPaths {
		node, p, ok := strings.Cut(a, "=")
		if !ok || node == "" || p == "" {
			fmt.Fprintf(stderr, "check: --rejections %q is not NODE=PATH\n", a)
			return report.ExitUsage
		}
		set, err := rejections.Load(node, p)
		if err != nil {
			rep.Errors = append(rep.Errors, report.Error{Message: "rejections: " + err.Error()})
			exit = report.ExitNoInput
			continue
		}
		id := fmt.Sprintf("in-%d", len(rep.Run.Inputs)+1)
		set.SetInput(id)
		in.Rejections = append(in.Rejections, set)
		in.Given[check.Rejections] = true
		rep.Run.Inputs = append(rep.Run.Inputs, report.Input{ID: id, Kind: "rpc", Node: set.Node, Path: p, SHA256: set.SHA256, Records: len(set.Records)})
		idParts = append(idParts, set.SHA256)
		for _, m := range set.Problems {
			rep.Errors = append(rep.Errors, report.Error{Message: "rejections " + p + ": " + m})
		}
	}
	if *chainCfg != "" {
		b, err := os.ReadFile(*chainCfg)
		if err != nil {
			rep.Errors = append(rep.Errors, report.Error{Message: "chain config: " + err.Error()})
			exit = report.ExitNoInput
		} else if cfg, err := params.ParseGenesis(b); err != nil {
			rep.Errors = append(rep.Errors, report.Error{Message: "chain config: " + err.Error()})
			exit = report.ExitNoInput
		} else {
			in.Config = cfg
			in.Given[check.ChainConfig] = true
			id := fmt.Sprintf("in-%d", len(rep.Run.Inputs)+1)
			sum := sha256Hex(b)
			rep.Run.Inputs = append(rep.Run.Inputs, report.Input{ID: id, Kind: "genesis", Path: *chainCfg, SHA256: sum})
			idParts = append(idParts, sum)
		}
	}

	if *headerRPC != "" || *headerBlocks != "" || *headerOffline || *headerCache != "" {
		fingerprint, err := loadHeaders(ctx, in, rep, headerOptions{RPC: *headerRPC, Blocks: *headerBlocks, Cache: *headerCache, Offline: *headerOffline, From: *headerFrom, To: *headerTo, Node: *headerNode, Name: *headerName, Rate: *headerRate})
		if err != nil {
			fmt.Fprintf(stderr, "headers: %v\n", err)
			rep.Errors = append(rep.Errors, report.Error{Message: "header input unavailable or invalid; see command output"})
			exit = report.ExitNoInput
		} else {
			idParts = append(idParts, fingerprint)
		}
	}

	// Selection.
	var sel []string
	if *checks != "" {
		sel = splitList(*checks)
	}
	selected, unknown := selectRows(sel)
	var required []string
	if *requireDecided != "" {
		ids, err := readIDs(*requireDecided)
		if err != nil {
			fmt.Fprintf(stderr, "check: %v\n", err)
			return report.ExitUsage
		}
		required = ids
		for _, id := range ids {
			if _, ok := catalog.Lookup(id); !ok {
				unknown = append(unknown, id)
			} else {
				selected[id] = true
			}
		}
	}

	// Checkers.
	out := check.Run(ctx, in, selected)
	for _, m := range out.Errors {
		rep.Errors = append(rep.Errors, report.Error{Message: m})
		exit = maxExit(exit, report.ExitInternal)
	}
	var entries []report.Entry
	for _, id := range sortedKeys(selected) {
		entries = append(entries, checkerReportEntry(id, out))
	}
	seen := map[string]bool{}
	for _, id := range unknown {
		if seen[id] || selected[id] {
			continue
		}
		seen[id] = true
		entries = append(entries, report.Entry{ID: id, Undecided: verdict.NotInBuild,
			Detail: "this build does not know the requirement; it has no checker for it"})
	}
	for _, e := range entries {
		rep.Results = append(rep.Results, report.MakeResult(e))
	}
	report.SortResults(rep.Results)
	for _, o := range out.Observations {
		rep.Observations = append(rep.Observations, observation(len(rep.Observations)+1, o))
	}

	// Summary and exit code.
	pol := report.Policy{FailOn: map[string]bool{}, RequireDecided: required, MinCoverage: *minCoverage}
	for _, s := range splitList(*failOn) {
		pol.FailOn[s] = true
	}
	sum, problems := report.Summarize(rep.Results, entries, pol)
	for _, p := range problems {
		rep.Errors = append(rep.Errors, report.Error{Message: "coverage policy: " + p})
	}
	// A failure made undecided by a behaviour this build does not know
	// must not end in a clean exit where a decided one of its severity
	// would fail.
	var undecidedFailures []string
	for _, o := range out.Observations {
		if o.Kind != check.UndecidedFailure {
			continue
		}
		for _, id := range o.Requirements {
			msg := fmt.Sprintf("%s: %d failed instance(s) on node %s are undecided: %s", id, max(o.Count, 1), o.Node, o.Note)
			undecidedFailures = append(undecidedFailures, msg)
			if pol.FailOn[catalog.DefaultSeverity(id)] {
				rep.Errors = append(rep.Errors, report.Error{Checker: o.Checker, Message: "coverage policy: " + msg})
				sum.ExitCode = combineExit(sum.ExitCode, report.ExitCoverage)
			}
		}
	}
	sum.Observations = len(rep.Observations)
	exit = combineExit(exit, sum.ExitCode)
	sum.ExitCode = exit
	rep.Summary = sum

	options := map[string]any{"checks": sel, "fail_on": splitList(*failOn), "min_coverage": *minCoverage}
	for k, v := range rep.Run.Options {
		options[k] = v
	}
	if *requireDecided != "" {
		options["require_decided"] = required
	}
	fillRun(rep, "check", append(idParts, fmt.Sprint(options), *clockModel), started)
	rep.Run.Clock = report.Clock{Model: *clockModel, SkewMs: *skew, SchedMs: *sched, MarginMs: *margin}
	rep.Run.Options = options
	if err := writeReport(*outPath, stdout, rep); err != nil {
		fmt.Fprintf(stderr, "check: %v\n", err)
		return report.ExitInternal
	}
	fmt.Fprintf(stderr, "check: %s\n", sum.Requirements.Line())
	for _, m := range append(problems, undecidedFailures...) {
		fmt.Fprintf(stderr, "check: %s\n", m)
	}
	return exit
}

// checkerReportEntry preserves a missing primary verdict while retaining
// supplemental CANNOT observations that can run with independently supplied data.
func checkerReportEntry(id string, out *check.Outcome) report.Entry {
	row, _ := catalog.RowOf(id)
	e := report.Entry{ID: id, Checker: row.Checker}
	c, ok := check.ForRequirement(id)
	switch {
	case !ok:
		e.NotRun, e.Detail = true, "no checker for this requirement in this build yet"
	case out.Missing[c.Name()] != nil:
		e.Checker = c.Name()
		e.Undecided = verdict.MissingData
		e.Detail = fmt.Sprintf("the checker needs input of kind %v", out.Missing[c.Name()])
	case !out.Ran[c.Name()]:
		e.Checker = c.Name()
		e.Undecided = verdict.MissingData
		e.Detail = "the checker failed; see errors"
	default:
		e.Checker = c.Name()
		e.Instances = out.Instances[id]
	}
	if !e.NotRun && len(e.Instances) == 0 && len(out.Instances[id]) > 0 {
		missing := verdict.Instance{Requirement: id, Key: "primary-unavailable:" + c.Name(),
			Verdict: verdict.CannotDecide, Reason: verdict.MissingData, Message: e.Detail,
			Actual:   map[string]string{"primary_checker": c.Name(), "status": "unavailable"},
			Evidence: []evidence.Pointer{{Kind: evidence.KindComputed, Name: "primary_checker", Value: c.Name()}}}
		e.Instances = append([]verdict.Instance{missing}, out.Instances[id]...)
	}
	return e
}

// selectRows returns the catalog rows chosen by the selection tokens, and
// the requirement IDs among the tokens that this build does not know.
func selectRows(tokens []string) (map[string]bool, []string) {
	sel := map[string]bool{}
	var unknown []string
	rows := catalog.Rows()
	if len(tokens) == 0 {
		for _, r := range rows {
			sel[r.Requirement] = true
		}
		return sel, nil
	}
	for _, t := range tokens {
		switch {
		case catalog.ValidID(t):
			if _, ok := catalog.Lookup(t); ok {
				sel[t] = true
			} else {
				unknown = append(unknown, t)
			}
		case t == "P0" || t == "P1" || t == "P2" || t == "V":
			for _, r := range rows {
				if r.Priority == t {
					sel[r.Requirement] = true
				}
			}
		default:
			for _, r := range rows {
				if ok, _ := path.Match(t, r.Checker); ok {
					sel[r.Requirement] = true
				}
			}
			// Observer names select related public requirements without
			// replacing their primary conformance checker.
			for _, observer := range check.AllObservers() {
				if matched, _ := path.Match(t, observer.Name()); !matched {
					continue
				}
				for _, id := range observer.Requirements() {
					if _, public := catalog.Lookup(id); public {
						sel[id] = true
					}
				}
			}
		}
	}
	return sel, unknown
}

func nodesOf(set *events.Set) []report.Node {
	inputs := map[string][]string{}
	for _, x := range set.Inputs {
		for _, n := range x.Nodes {
			inputs[n] = append(inputs[n], x.ID)
		}
	}
	senders := map[string]bool{}
	for _, r := range set.Runs {
		for _, e := range r.Events {
			if e.Kind == "SEND" && e.Str("cause") == "broadcast" {
				senders[r.Node] = true
				break
			}
		}
	}
	var out []report.Node
	for _, n := range sortedKeysOf(set.Nodes) {
		info := set.Nodes[n]
		role := "unknown"
		if senders[n] {
			role = "validator"
		}
		out = append(out, report.Node{ID: n, Address: info.Address, Impl: info.Impl, Role: role, Inputs: inputs[n]})
	}
	return out
}

func observation(n int, o check.Observation) report.Observation {
	x := report.Observation{ID: fmt.Sprintf("OBS-%04d", n), Kind: o.Kind, Imp: o.Labels, Requirements: o.Requirements,
		Checker: o.Checker, Node: o.Node, Count: max(o.Count, 1), Note: o.Note, Evidence: o.Instance.Evidence}
	if x.Imp == nil {
		x.Imp = []string{}
	}
	return x
}

func fillRun(rep *report.Report, command string, idParts []string, started time.Time) {
	spec := catalog.SpecInfo()
	all, obs := catalog.Counts()
	rep.Run.ID = report.RunID(append([]string{command, catalog.SHA256()}, idParts...)...)
	rep.Run.StartedAt = started.Format(time.RFC3339Nano)
	rep.Run.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	rep.Run.Inspector = report.Inspector{Version: buildinfo.Version, Commit: buildinfo.Commit(), Go: buildinfo.Go(),
		Build: buildinfo.Build(), CatalogSHA256: catalog.SHA256()}
	rep.Run.Spec = report.Spec{Repo: spec.Repo, Commit: spec.Commit, ReferenceCommit: spec.ReferenceCommit,
		RequirementCount: all, ObservableCount: obs}
	rep.Run.Command = sanitizedCommand(os.Args[1:])
}

// combineExit returns the smallest non-zero exit code of a and b.
func combineExit(a, b int) int {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	case a < b:
		return a
	}
	return b
}

func maxExit(a, b int) int {
	if a == 0 {
		return b
	}
	return combineExit(a, b)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// frameNodes lists the nodes of a frame dump.
func frameNodes(d *frames.Dump) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range d.Records {
		if !seen[r.Node] {
			seen[r.Node] = true
			out = append(out, r.Node)
		}
	}
	sort.Strings(out)
	return out
}

func sanitizedCommand(args []string) []string {
	out := append([]string{"wbft-inspector"}, args...)
	for i := 1; i < len(out); i++ {
		if out[i] == "--rpc" && i+1 < len(out) {
			c, _ := rpc.New(out[i+1], 5)
			src := headers.Source{Client: c}
			out[i+1] = src.Endpoint()
			i++
		} else if strings.HasPrefix(out[i], "--rpc=") {
			c, _ := rpc.New(strings.TrimPrefix(out[i], "--rpc="), 5)
			src := headers.Source{Client: c}
			out[i] = "--rpc=" + src.Endpoint()
		}
	}
	return out
}
