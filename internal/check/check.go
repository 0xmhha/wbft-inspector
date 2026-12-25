// Package check holds the checker registry and runs the checkers.
//
// A checker decides one or more requirements. Checkers register themselves
// with Register from an init function of their package; the command imports
// those packages. Another build can add checkers the same way, by compiling
// in a package that registers them (for example with go build -overlay),
// without any change to the code of this repository.
package check

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/0xmhha/wbft-inspector/internal/events"
	"github.com/0xmhha/wbft-inspector/internal/frames"
	"github.com/0xmhha/wbft-inspector/internal/headers"
	"github.com/0xmhha/wbft-inspector/internal/rejections"
	"github.com/0xmhha/wbft-inspector/internal/spec/params"
	"github.com/0xmhha/wbft-inspector/internal/syncobs"
	"github.com/0xmhha/wbft-inspector/internal/verdict"
)

// Kind is a kind of input.
type Kind string

// Input kinds.
const (
	SyncObservations Kind = "sync_observations" // typed downloader notification files
	Events           Kind = "events"            // consensus event streams
	Frames           Kind = "frames"            // frame dumps (R-01)
	ChainConfig      Kind = "chain_config"      // genesis chain configuration
	Rejections       Kind = "rejections"        // the nodes' rejected blocks and proposals (R-09)
	Headers          Kind = "headers"
)

// Clock is the clock model of a check: the tolerance of time comparisons
// between two records of one node (see Clock.Timing).
type Clock struct {
	Model   string // shared-host, ntp or unknown
	SkewMs  float64
	SchedMs float64 // upper bound of timer callback and event loop delay
	Margin  float64 // extra margin, milliseconds
}

// Inputs is what the checkers read. A checker must be deterministic: no
// wall clock, no randomness and no network; everything comes from Inputs.
type Inputs struct {
	SyncObservations []*syncobs.Source // independently recorded typed notifications
	Headers          *headers.Range
	Events           *events.Set       // nil when no event stream was given
	Frames           []*frames.Dump    // frame dumps, in the order given
	Rejections       []*rejections.Set // per node, in the order given
	Config           *params.Config    // nil when no chain configuration was given
	Clock            Clock
	Given            map[Kind]bool
	// CountPassed drops the message and the evidence of every passed
	// instance: a report only counts them.
	CountPassed bool
}

// LogReader is implemented by a checker that can say whether it judges runs
// read from logs (events.Run.FromLog). Only a checker that uses no
// monotonic time judges them, and only a complete log run (events.Run.
// Complete). For a log run it did not read, a checker gets CANNOT_DECIDE
// instances: NEEDS_NODE_FEATURE (it needs the event stream's monotonic
// time) or LOG_LEVEL (the log may miss records).
type LogReader interface {
	JudgesLogs() bool
}

// Emitter receives instance verdicts.
type Emitter interface {
	Emit(verdict.Instance)
}

// Checker decides one or more requirements.
type Checker interface {
	// Name is the checker name of the catalog, e.g. "timer.round_timeout".
	Name() string
	// Requirements lists the requirement IDs it emits verdicts for.
	Requirements() []string
	// Needs lists the input kinds without which it cannot run at all.
	Needs() []Kind
	// Run decides the instances found in the inputs.
	Run(ctx context.Context, in *Inputs, out Emitter) error
}

var (
	mu        sync.Mutex
	checkers  = map[string]Checker{}
	observers = map[string]Checker{}
)

// Register adds a checker. It panics if the name is taken or if another
// checker already emits one of its requirements.
func Register(c Checker) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := checkers[c.Name()]; dup {
		panic(fmt.Sprintf("check: checker %s registered twice", c.Name()))
	}
	if _, dup := observers[c.Name()]; dup {
		panic(fmt.Sprintf("check: checker name %s belongs to an observer", c.Name()))
	}
	for _, o := range checkers {
		for _, a := range o.Requirements() {
			for _, b := range c.Requirements() {
				if a == b {
					panic(fmt.Sprintf("check: %s and %s both decide %s", o.Name(), c.Name(), a))
				}
			}
		}
	}
	checkers[c.Name()] = c
}

// RegisterObserver adds a supplemental CANNOT-only observation. Its related
// requirements do not grant catalog or conformance ownership. Primary
// existence is checked at Run time, after all package initializers.
func RegisterObserver(c Checker) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := checkers[c.Name()]; dup {
		panic(fmt.Sprintf("check: observer name %s belongs to a checker", c.Name()))
	}
	if _, dup := observers[c.Name()]; dup {
		panic(fmt.Sprintf("check: observer %s registered twice", c.Name()))
	}
	if len(c.Requirements()) == 0 {
		panic(fmt.Sprintf("check: observer %s has no related requirements", c.Name()))
	}
	observers[c.Name()] = c
}

// AllObservers returns supplemental observations separately from All and
// ForRequirement's primary catalog ownership.
func AllObservers() []Checker {
	mu.Lock()
	defer mu.Unlock()
	out := make([]Checker, 0, len(observers))
	for _, c := range observers {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// All returns the registered checkers sorted by name.
func All() []Checker {
	mu.Lock()
	defer mu.Unlock()
	out := make([]Checker, 0, len(checkers))
	for _, c := range checkers {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// ForRequirement returns the checker that decides a requirement.
func ForRequirement(id string) (Checker, bool) {
	for _, c := range All() {
		for _, r := range c.Requirements() {
			if r == id {
				return c, true
			}
		}
	}
	return nil, false
}

// Explainer decides whether a failed instance on a node that declared
// optional behaviours is explained by those behaviours. The public build has
// none. It knows only the behaviours of PublicBehaviours: a failure on a
// node that declares only those stays a failure unless the requirement is
// one they change. Any other failure on such a node becomes CANNOT_DECIDE
// with the reason NOT_IN_BUILD, because the public build cannot tell which
// requirements the behaviour changes. Such a failure is not hidden: it is
// also reported as an observation of kind UndecidedFailure. A build that
// can tell registers an Explainer.
type Explainer interface {
	// Explain returns true and a note when the behaviours of the node
	// explain the difference; the instance then becomes an observation.
	Explain(node *events.NodeInfo, in verdict.Instance) (bool, Observation)
}

// Observation is a finding that is not a verdict (report "observations").
type Observation struct {
	Kind         string
	Labels       []string
	Requirements []string
	Checker      string
	Node         string
	Note         string
	Instance     verdict.Instance
	// Count is the number of instances the observation stands for; zero
	// means one.
	Count int
}

// UndecidedFailure is the kind of the observation that records failures
// made undecided because their node declares behaviours this build does
// not know. Labels names those behaviours, Requirements the requirement,
// Count the failed instances of that requirement on the node and Instance
// the first of them. The instances themselves are CANNOT_DECIDE
// (NOT_IN_BUILD).
const UndecidedFailure = "undecided_failure"

var explainer Explainer

// SetExplainer installs an Explainer.
func SetExplainer(e Explainer) {
	mu.Lock()
	defer mu.Unlock()
	explainer = e
}

func currentExplainer() Explainer {
	mu.Lock()
	defer mu.Unlock()
	return explainer
}

// Outcome is the result of running the checkers.
type Outcome struct {
	// Instances by requirement ID.
	Instances map[string][]verdict.Instance
	// Ran lists the checkers that ran; Missing the ones that could not run,
	// with the input kinds they lacked.
	Ran     map[string]bool
	Missing map[string][]Kind
	// Errors are checker failures (not verdicts).
	Errors       []string
	Observations []Observation
}

type collector struct {
	retry           *retryPolicyIndex
	c               Checker
	want            map[string]bool
	out             *Outcome
	errs            *[]string
	observationOnly bool
	countPassed     bool // Inputs.CountPassed
}

func (k *collector) Emit(i verdict.Instance) {
	if !k.want[i.Requirement] {
		*k.errs = append(*k.errs, fmt.Sprintf("checker %s emitted %s, which it does not declare", k.c.Name(), i.Requirement))
		return
	}
	// Check the raw verdict before any policy can transform it.
	if k.observationOnly && i.Verdict != verdict.CannotDecide {
		*k.errs = append(*k.errs, fmt.Sprintf("observer %s emitted %s; only CANNOT_DECIDE is allowed", k.c.Name(), i.Verdict))
		return
	}
	i = k.retry.gate(i)
	if k.countPassed && i.Verdict == verdict.Pass {
		// A report counts the passed instances and shows none of them. They
		// are most of the instances, more than a million in a long run, and
		// one evidence pointer takes about 400 bytes.
		i.Message, i.Step, i.Expected, i.Actual, i.Evidence = "", "", nil, nil, nil
	}
	k.out.Instances[i.Requirement] = append(k.out.Instances[i.Requirement], i)
}

// Run runs the checkers that decide any of the selected requirements.
func Run(ctx context.Context, in *Inputs, selected map[string]bool) *Outcome {
	out := &Outcome{Instances: map[string][]verdict.Instance{}, Ran: map[string]bool{}, Missing: map[string][]Kind{}}
	retry := newRetryPolicyIndex(in)
	type execution struct {
		checker         Checker
		observationOnly bool
	}
	var executions []execution
	for _, c := range All() {
		executions = append(executions, execution{checker: c})
	}
	for _, c := range AllObservers() {
		executions = append(executions, execution{checker: c, observationOnly: true})
	}
	for _, entry := range executions {
		c := entry.checker
		use := false
		for _, r := range c.Requirements() {
			if selected[r] {
				use = true
			}
		}
		if !use {
			continue
		}
		if entry.observationOnly {
			owned := true
			for _, id := range c.Requirements() {
				if _, ok := ForRequirement(id); !ok {
					out.Errors = append(out.Errors, fmt.Sprintf("observer %s has no primary checker for %s", c.Name(), id))
					owned = false
				}
			}
			if !owned {
				continue
			}
		}
		var lack []Kind
		for _, k := range c.Needs() {
			if !in.Given[k] {
				lack = append(lack, k)
			}
		}
		if len(lack) > 0 {
			out.Missing[c.Name()] = lack
			continue
		}
		want := map[string]bool{}
		for _, r := range c.Requirements() {
			want[r] = true
		}
		col := &collector{retry: retry, c: c, want: want, out: out, errs: &out.Errors, observationOnly: entry.observationOnly, countPassed: in.CountPassed}
		cin, skipped := executionInputs(in, c, entry.observationOnly)
		if cin.Events != nil && len(cin.Events.Runs) == 0 && len(skipped) > 0 {
			// Only log runs this checker does not judge.
			for _, r := range skipped {
				skipLogRun(c, r, col)
			}
			out.Ran[c.Name()] = true
			continue
		}
		for _, r := range skipped {
			skipLogRun(c, r, col)
		}
		if err := safeRun(ctx, c, cin, col); err != nil {
			out.Errors = append(out.Errors, fmt.Sprintf("checker %s: %v", c.Name(), err))
			continue
		}
		out.Ran[c.Name()] = true
	}
	applyLost(in, out)
	applyOptional(in, out)
	return out
}

// applyLost turns a FAIL anchored at an event of a run that lost records
// (events.Run.Lost: the node's writer dropped them) into CANNOT_DECIDE
// MISSING_DATA: the lost records may hold what the checker found missing,
// or change the state it reconstructed. A FAIL anchored elsewhere (frames,
// rejections) is left to its checker, which reads the frame dump's own
// dropped records.
func applyLost(in *Inputs, out *Outcome) {
	if in.Events == nil {
		return
	}
	lost := map[string][]events.Span{}
	for _, r := range in.Events.Runs {
		if len(r.Lost) > 0 {
			lost[r.Node+"/"+r.ID] = r.Lost
		}
	}
	if len(lost) == 0 {
		return
	}
	for req, insts := range out.Instances {
		for i, x := range insts {
			run, ok := eventRun(x.Key)
			if x.Verdict != verdict.Fail || !ok {
				continue
			}
			spans := lost[x.Node+"/"+run]
			if len(spans) == 0 {
				continue
			}
			n := uint64(0)
			for _, sp := range spans {
				n += sp.To - sp.From + 1
			}
			x.Verdict, x.Reason = verdict.CannotDecide, verdict.MissingData
			x.Message = fmt.Sprintf("run %s lost %d event records (first seq %d); they may explain the difference: %s", run, n, spans[0].From, x.Message)
			insts[i] = x
		}
		out.Instances[req] = insts
	}
}

// eventRun returns the run of an instance key of an event record
// ("event:<run>:<seq>", Key).
func eventRun(key string) (string, bool) {
	rest, ok := strings.CutPrefix(key, "event:")
	if !ok {
		return "", false
	}
	i := strings.LastIndexByte(rest, ':')
	if i < 0 {
		return "", false
	}
	return rest[:i], true
}

// instanceRun returns the run of an instance key of an event or a frame
// record ("event:<run>:<seq>", "frame:<run>:<seq>") or of a downloader
// notification ("sync:<run>:<sequence>").
func instanceRun(key string) (string, bool) {
	if run, ok := eventRun(key); ok {
		return run, true
	}
	rest, ok := strings.CutPrefix(key, "frame:")
	if !ok {
		rest, ok = strings.CutPrefix(key, "sync:")
	}
	i := strings.LastIndexByte(rest, ':')
	if !ok || i < 0 {
		return "", false
	}
	return rest[:i], true
}

// executionInputs keeps optional-event filtering without allowing unsupported
// logs to suppress an observer's independently supplied frame input.
func executionInputs(in *Inputs, c Checker, observationOnly bool) (*Inputs, []*events.Run) {
	cin, skipped := forChecker(in, c)
	if observationOnly && !slices.Contains(c.Needs(), Events) {
		skipped = nil
	}
	return cin, skipped
}

// forChecker returns the inputs of checker c: without the log runs it does
// not judge, which it returns.
func forChecker(in *Inputs, c Checker) (*Inputs, []*events.Run) {
	if in.Events == nil {
		return in, nil
	}
	lr, ok := c.(LogReader)
	judges := ok && lr.JudgesLogs()
	var keep, skipped []*events.Run
	for _, r := range in.Events.Runs {
		if r.FromLog && (!judges || !r.Complete) {
			skipped = append(skipped, r)
		} else {
			keep = append(keep, r)
		}
	}
	if len(skipped) == 0 {
		return in, nil
	}
	set := *in.Events
	set.Runs = keep
	cin := *in
	cin.Events = &set
	return &cin, skipped
}

// skipLogRun emits, for each requirement of c, a CANNOT_DECIDE instance
// for log run r that c did not read.
func skipLogRun(c Checker, r *events.Run, e Emitter) {
	why, reason := "the checker measures monotonic time, which only the event stream carries", verdict.NeedsNodeFeature
	if lr, ok := c.(LogReader); ok && lr.JudgesLogs() {
		why, reason = "the log does not show both consensus modules at trace from its start, so records may be missing", verdict.LogLevel
	}
	for _, req := range c.Requirements() {
		e.Emit(verdict.Instance{Requirement: req, Node: r.Node, Key: "logrun:" + r.ID, Verdict: verdict.CannotDecide,
			Reason: reason, Message: fmt.Sprintf("log run %s (%s) not judged: %s", r.ID, r.Input, why)})
	}
}

func safeRun(ctx context.Context, c Checker, in *Inputs, e Emitter) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return c.Run(ctx, in, e)
}

// PublicBehaviours are the optional behaviours this build knows, with the
// requirements whose verdict they change. A public wbft node always
// declares its local defaults:
//   - one_round0_proposal: the proposer sends no second PRE-PREPARE in a
//     round-0 view, where the reference does on a second request
//     (WBFT-SM-032 and the MAY of WBFT-SM-082).
//   - bad_block_release_mark: the core marks a ROUND-CHANGE whose prepared
//     pair the bad-block rule released, for the node's signer only; the
//     messages are those of the reference.
//
// Node options that a wbft node declares when they are enabled
// (consensus.KnownImprovements less the restart-safety rules). Each lists
// the requirements whose text the option departs from; a comment in the
// list says what it changes. Among them:
//   - commit_watchdog: after the decision the round timer is replaced by a
//     monitor of the decided block's import, renewed while the import is
//     pending (WBFT-SM-050, WBFT-TIMER-016). When the import is slower than
//     the remaining round time, its expiry renews the monitor instead of
//     starting round r+1 or entering (h+1, 0) after the head advanced
//     (WBFT-TIMER-015, WBFT-TIMER-017).
//   - bind_prior_head, verify_merged_prev_seals: a proposal takes its
//     previous-block seals from the adopted parent and its sealing set, or
//     checks the assembled seals against the parent before returning the
//     header. The header differs from the reference one only where that
//     one fails verification at every node. They change only where the
//     previous seals of a proposal come from (WBFT-SM-067).
//   - require_initial_round_budget only refuses to start a node whose
//     round-0 timeout does not exceed the block period; a node that starts
//     behaves as the reference.
//
// Parent-epoch lookup follows the requested parent chain rather than a
// canonical index. Its declaration changes canonical-first lookup rules.
// Integer thresholds and checked proposer configuration declare only the
// corresponding numeric and missing-policy requirement changes.
//
// A refusal of the node's signer is not a behaviour of this list: the
// node records it (HEALTH privval_refusal, sign_floor_skip) and the
// checkers do not count the message it did not send.
var PublicBehaviours = map[string][]string{
	"round_change_retry":       {"WBFT-TIMER-003", "WBFT-TIMER-020", "WBFT-TIMER-024", "WBFT-NET-023", "WBFT-NET-032"},
	"one_round0_proposal":      {"WBFT-SM-032", "WBFT-SM-082"},
	"bad_block_release_mark":   nil,
	"parent_epoch_lookup":      {"WBFT-HDR-071", "WBFT-APP-003"},
	"integer_quorum":           {"WBFT-VAL-002", "WBFT-VAL-003"},
	"checked_proposer_policy":  {"WBFT-PARAM-032", "WBFT-PARAM-034"},
	"commit_watchdog":          {"WBFT-SM-050", "WBFT-TIMER-015", "WBFT-TIMER-016", "WBFT-TIMER-017"},
	"bind_prior_head":          {"WBFT-SM-067"},
	"verify_merged_prev_seals": {"WBFT-SM-067"},
	// A failed import of the decided block starts round r+1 and sends its
	// ROUND-CHANGE at once.
	"advance_on_commit_failure": {"WBFT-SM-050", "WBFT-SM-051", "WBFT-SM-089", "WBFT-APP-100"},
	// A new sequence starts at round 0 whatever round was requested; the
	// builder is told round 0 and the old target ROUND-CHANGE is not sent.
	"reset_height_state": {"WBFT-SM-028", "WBFT-SM-029", "WBFT-SM-051", "WBFT-SM-057", "WBFT-SM-080",
		"WBFT-TIMER-015", "WBFT-TIMER-017", "WBFT-TIMER-041"},
	// The backlog keeps a source's FUTURE entries and releases its ready
	// ones behind them.
	"scan_ready_backlog": {"WBFT-SM-072", "WBFT-SM-073"},
	// An expiry of a cancelled, replaced or other-view retry timer does
	// nothing.
	"cancel_stale_retries": {"WBFT-SM-077", "WBFT-SM-081", "WBFT-TIMER-021", "WBFT-TIMER-022"},
	// The F+1 rule also fires when more than F+1 senders are ahead.
	"follow_higher_rounds": {"WBFT-SM-057", "WBFT-SM-058", "WBFT-SM-089"},
	// The prepared certificate lives and dies with the prepared pair.
	"bind_prepared_certificate": {"WBFT-SM-024", "WBFT-SM-028", "WBFT-SM-053"},
	// An extra seal without a target proposal is not relayed: the message
	// ends in IGNORE instead of the OK of add_extra_seal.
	"drop_unbound_extra_seals": {"WBFT-SM-020", "WBFT-SM-063"},
	// A ROUND-CHANGE quorum without a proposal is relayed, and a later
	// builder request in that round is proposed.
	"resume_round_proposals": {"WBFT-SM-032", "WBFT-SM-058"},
	// The highest prepared certificate of a round is chosen again after a
	// sender replaces its ROUND-CHANGE.
	"refresh_round_certificates": {"WBFT-SM-035", "WBFT-SM-055", "WBFT-SM-058", "WBFT-SM-059"},
	// The bad-block rule clears only the current height's extra seals.
	"clear_current_extra_seals": {"WBFT-SM-024", "WBFT-SM-067", "WBFT-SM-068"},
	// A prepared block is validated before it is proposed again, and a
	// future one waits on its own timer.
	"validate_round_proposals": {"WBFT-SM-018", "WBFT-SM-059"},
	// The round-timeout cap applies from round 0.
	"cap_initial_round_timeout": {"WBFT-TIMER-002", "WBFT-TIMER-005", "WBFT-TIMER-006", "WBFT-TIMER-010",
		"WBFT-TIMER-012", "WBFT-SM-089"},
	// The future-time allowance follows the transitions, and a future
	// proposal waits until its time less the allowance.
	"use_future_time_allowance": {"WBFT-TIMER-004", "WBFT-TIMER-030", "WBFT-HDR-063", "WBFT-HDR-081",
		"WBFT-PARAM-033", "SNET-CFG-015", "SNET-SYNC-052"},
	// A future proposal whose wait exceeds the round timeout is rejected.
	"limit_future_proposal_wait":   {"WBFT-SM-038", "WBFT-TIMER-030", "WBFT-HDR-063"},
	"require_initial_round_budget": nil,
	// Accepting a proposal keeps the running round timer.
	"preserve_round_deadline": {"WBFT-SM-039", "WBFT-SM-075", "WBFT-SM-089", "WBFT-TIMER-012", "WBFT-TIMER-023"},
	// A paused engine drops consensus frames without a disconnect.
	"keep_stopped_peers": {"WBFT-NET-020", "WBFT-NET-027"},
	// A fresh proposal must be authored by its sender, and a re-proposal
	// keeps the original author.
	"bind_fresh_proposal_author": {"WBFT-SM-034", "WBFT-SM-037"},
	// Header verification checks the presence of the epoch information
	// before the seals.
	"check_epoch_info_presence": {"WBFT-HDR-080", "WBFT-HDR-131"},
	// The next height waits for its validator set instead of starting with
	// an empty one. A waiting node ignores every other input, also a future
	// timer expiry queued before (WBFT-TIMER-031).
	"defer_validator_start": {"WBFT-SM-022", "WBFT-SM-026", "WBFT-SM-050", "WBFT-SM-051", "WBFT-SM-057",
		"WBFT-SM-089", "WBFT-APP-040", "WBFT-TIMER-011", "WBFT-TIMER-015", "WBFT-TIMER-016", "WBFT-TIMER-017",
		"WBFT-TIMER-023", "WBFT-TIMER-031"},
	// A received 0x11 frame is dropped on receipt, before the stopped-engine
	// rule and the duplicate caches.
	"drop_legacy_inbound": {"WBFT-NET-012", "WBFT-NET-020", "WBFT-NET-023", "WBFT-NET-024", "WBFT-NET-027",
		"WBFT-MSG-050", "WBFT-PARAM-002"},
	// A proposal takes its previous seals from the parent found by hash.
	"prev_seal_by_parent_hash": {"WBFT-HDR-030", "WBFT-APP-003", "WBFT-SM-067"},
	// An undecodable 32-byte builder extra becomes the vanity of a proposal.
	"allow_32_byte_vanity": {"WBFT-HDR-018"},
	// A decided header that cannot be assembled moves the node to round r+1
	// before its ROUND-CHANGE, so it leaves the decided view (WBFT-SM-049,
	// WBFT-SM-050, and the failed-finalize case of WBFT-SM-051). The retry
	// is still armed for the current round, which is r+1, so WBFT-SM-052
	// holds.
	"advance_on_commit_header_failure": {"WBFT-SM-049", "WBFT-SM-050", "WBFT-SM-051"},
	// A peer that sent more than a limit of frames whose signature cannot
	// be recovered within a window is disconnected (close cause
	// invalid_signatures), where WBFT-NET-044 keeps it connected.
	"disconnect_invalid_signers": {"WBFT-NET-044"},
	// The core is also stopped during a synchronisation after the first one
	// that reports a gap of at least a minimum, where SNET-SYNC-030 stops it
	// only before the first synchronisation completed.
	"pause_on_resync": {"SNET-SYNC-030"},
	// The stop before the first successful synchronisation ends after a
	// limit without progress, and no synchronisation stops the core again
	// until one succeeded, where SNET-SYNC-030 stops it for as long as each
	// of these synchronisations runs.
	"limit_first_sync_stop": {"SNET-SYNC-030"},
	// A received message whose outer signature has a high S is ignored
	// (prefilter, reason high_s), where WBFT-CRYPTO-014 accepts it and
	// WBFT-MSG-003 takes its sender from the recovery. The equivocation
	// check of WBFT-SEC-041 recovers the received frames itself and accepts
	// a high S, so a pair it finds may hold a message the node ignored.
	"require_low_s_messages": {"WBFT-CRYPTO-014", "WBFT-MSG-003", "WBFT-SEC-041"},
	// A received ROUND-CHANGE whose re-encoding differs from its bytes is
	// ignored (prefilter, reason noncanonical), where WBFT-MSG-032 accepts
	// the other forms of an absent block or justification and WBFT-ENC-090
	// signs the re-encoded form.
	"require_canonical_round_changes": {"WBFT-MSG-032", "WBFT-ENC-090"},
	// The bad-block record of a local cause (the parent not stored, a block
	// in the future by the local clock, a stopping node, state not
	// available) is skipped by the proposal check, the release of a
	// prepared block and the commit watchdog, where WBFT-HDR-061 rejects the
	// proposal, WBFT-SM-024 releases the pair, WBFT-SEC-081 sends no vote
	// and WBFT-APP-100 does not decide the block again. IMPORT_FAIL does not
	// say whether a record is local, so a failure of the four on a node
	// that declares the option is undecided whatever the record's cause.
	"ignore_local_bad_blocks": {"WBFT-HDR-061", "WBFT-SEC-081", "WBFT-APP-100", "WBFT-SM-024"},
}

// unknownBehaviours returns the behaviours the node declares that are not
// in PublicBehaviours, in the order first seen, and whether it made a
// declaration without a name.
func unknownBehaviours(node *events.NodeInfo) (names []string, unnamed bool) {
	for _, b := range node.Behaviours {
		if _, ok := PublicBehaviours[b]; !ok {
			names = append(names, b)
		}
	}
	return names, node.Unnamed
}

// describeUnknown names the unknown behaviours and chain rules of a node
// for a message.
func describeUnknown(names, rules []string, unnamed bool) string {
	parts := append([]string(nil), names...)
	for _, r := range rules {
		parts = append(parts, "chain rule "+r)
	}
	if unnamed {
		parts = append(parts, "a declaration without a name")
	}
	return strings.Join(parts, ", ")
}

// publicOnly reports whether the node declares only behaviours of
// PublicBehaviours, and whether one of them changes requirement req. Its
// chain rules are not behaviours (see ChainRules).
func publicOnly(node *events.NodeInfo, req string) (only, changes bool) {
	if node.Unnamed {
		return false, false
	}
	for _, b := range node.Behaviours {
		reqs, ok := PublicBehaviours[b]
		if !ok {
			return false, false
		}
		if slices.Contains(reqs, req) {
			changes = true
		}
	}
	return true, changes
}

// nodeAddress is a node address in any letter case.
var nodeAddress = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)

// applyOptional handles failures on nodes that declared optional
// behaviours (see Explainer). A failure that a behaviour this build does
// not know may explain becomes CANNOT_DECIDE and is also recorded as an
// UndecidedFailure observation per node and requirement, so that a report
// without decided failures still shows it. A failure of an event, a frame
// or a downloader notification of a run is judged by what the node declared
// in that run, so a behaviour of one run does not hide the failures of
// another; any other failure, and one of a run whose NODE_START the input
// does not hold, by what the node declared in all runs.
//
// A node's chain rules (events.NodeInfo.Rules) change only the
// requirements ChainRules lists, and those only at and above the rule's
// activation height: a failure of such a requirement there is undecided
// (NOT_IN_BUILD, or INCONSISTENT_INPUT for a BLS reveal activation the
// chain configuration given contradicts, for the reveal content check also
// below the node's activation from a lower one of the configuration; a
// failure of the proposal order check that applied no reveal stays), and
// MISSING_DATA when the instance has no height. A chain rule this build
// does not know leaves every failure of the node undecided, as an unknown
// behaviour does.
func applyOptional(in *Inputs, out *Outcome) {
	if in.Events == nil {
		return
	}
	declared := map[[2]string]*events.NodeInfo{} // node, run -> its declarations
	nodeOf := func(x verdict.Instance) *events.NodeInfo {
		node := in.Events.Nodes[x.Node]
		if node == nil && nodeAddress.MatchString(x.Node) {
			// A header copy carries the label given (--header-node); an
			// address names the same node in any letter case.
			node = in.Events.Nodes[strings.ToLower(x.Node)]
		}
		run, ok := instanceRun(x.Key)
		if node == nil || !ok {
			return node
		}
		k := [2]string{x.Node, run}
		if n, seen := declared[k]; seen {
			return n
		}
		if n, started := in.Events.RunNode(x.Node, run); started {
			node = n
		}
		declared[k] = node
		return node
	}
	ex := currentExplainer()
	h := &heights{in: in}
	reqs := make([]string, 0, len(out.Instances))
	for req := range out.Instances {
		reqs = append(reqs, req)
	}
	sort.Strings(reqs)
	for _, req := range reqs {
		insts := out.Instances[req]
		kept := insts[:0]
		undecided := map[string]*Observation{}
		for _, x := range insts {
			if x.Verdict != verdict.Fail {
				kept = append(kept, x)
				continue
			}
			node := retryOptionalNode(in, x, nodeOf(x))
			if node == nil || !node.Optional {
				kept = append(kept, x)
				continue
			}
			if ex != nil {
				if ok, obs := ex.Explain(node, x); ok {
					obs.Instance = x
					out.Observations = append(out.Observations, obs)
					continue
				}
			}
			only, changes := publicOnly(node, req)
			rules := unknownRules(node)
			only = only && len(rules) == 0
			var reason verdict.Reason
			var note string
			if only && !changes {
				if reason, note = chainRuleReason(in, h, node, x); reason == "" {
					kept = append(kept, x)
					continue
				}
			}
			failed := x
			x.Verdict, x.Reason = verdict.CannotDecide, verdict.NotInBuild
			if only {
				x.Message = "the node declares optional behaviours; this build cannot tell whether they explain the difference: " + x.Message
				if !changes {
					x.Reason, x.Message = reason, note+": "+failed.Message
				}
				kept = append(kept, x)
				continue
			}
			behaviours, unnamed := unknownBehaviours(node)
			unknown := describeUnknown(behaviours, rules, unnamed)
			names := append(behaviours, rules...)
			x.Message = "the node declares behaviours this build does not know (" + unknown + "); this build cannot tell whether they explain the difference: " + x.Message
			kept = append(kept, x)
			o := undecided[x.Node]
			if o == nil {
				o = &Observation{Kind: UndecidedFailure, Labels: names, Requirements: []string{req}, Node: x.Node, Instance: failed,
					Note: "failures on a node that declares behaviours this build does not know (" + unknown + ") are reported CANNOT_DECIDE (NOT_IN_BUILD)"}
				if c, ok := ForRequirement(req); ok {
					o.Checker = c.Name()
				}
				undecided[x.Node] = o
			} else if failed.Key < o.Instance.Key {
				o.Instance = failed
			}
			o.Count++
		}
		out.Instances[req] = kept
		nodes := make([]string, 0, len(undecided))
		for n := range undecided {
			nodes = append(nodes, n)
		}
		sort.Strings(nodes)
		for _, n := range nodes {
			o := undecided[n]
			o.Note += "; first: " + o.Instance.Message
			out.Observations = append(out.Observations, *o)
		}
	}
}
