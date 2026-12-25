// Package events reads consensus event streams: JSON Lines files with one
// event per line, in the event vocabulary shared by nodes and the inspector
// (NODE_START, ROUND_ENTER, TIMER_ARM, SEND, MSG_OUTCOME, ...). The wbft node
// and its simulator write this format (format version 1).
//
// Every record has the common fields v, node, run, seq, t_wall, t_mono_ns and
// kind, optionally view, step, imp and src; the kind-specific fields follow
// at the top level. A run is one process of one node; seq increases by one
// per record within a run, and t_mono_ns is the monotonic clock of that
// process. step numbers the inputs of one engine run.
package events

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// FormatVersion is the event format this package reads.
const FormatVersion = 1

// View is the view field: sequence and round as decimal strings.
type View struct {
	Seq   string `json:"seq"`
	Round string `json:"round"`
}

// SeqBig returns the sequence, or nil if it is not a decimal number.
func (v *View) SeqBig() *big.Int { return dec(v.Seq) }

// RoundBig returns the round, or nil if it is not a decimal number.
func (v *View) RoundBig() *big.Int { return dec(v.Round) }

// String returns "(seq, round)".
func (v *View) String() string {
	if v == nil {
		return "(none)"
	}
	return "(" + v.Seq + ", " + v.Round + ")"
}

// Equal reports whether two views are the same.
func (v *View) Equal(w *View) bool {
	if v == nil || w == nil {
		return v == w
	}
	return v.Seq == w.Seq && v.Round == w.Round
}

func dec(s string) *big.Int {
	b, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return nil
	}
	return b
}

// Event is one record.
type Event struct {
	Input string // input id of the file
	Line  int    // 1-based line in the file
	Node  string
	Run   string
	Seq   uint64
	TWall string
	TMono int64
	Kind  string
	View  *View
	Step  *uint64
	Imp   []string
	Src   string
	F     map[string]json.RawMessage // kind-specific fields
	// FromLog marks an event read from a log line (package logs): TMono is
	// not a monotonic time, Seq numbers the mapped lines, and a record the
	// node did not log at its level is missing without a gap.
	FromLog bool
}

// Str returns a string field, or "".
func (e *Event) Str(k string) string {
	raw := e.F[k]
	if s, ok := plainString(raw); ok {
		return s
	}
	var s string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

// plainString returns the value of a JSON string of ASCII characters
// without escapes, as almost every string field is. Checkers read the
// fields of all events of a run many times, and this takes a small part of
// the time of json.Unmarshal.
func plainString(raw []byte) (string, bool) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", false
	}
	raw = raw[1 : len(raw)-1]
	for _, c := range raw {
		if c < ' ' || c >= utf8.RuneSelf || c == '\\' || c == '"' {
			return "", false
		}
	}
	return string(raw), true
}

// Int returns an integer field.
func (e *Event) Int(k string) (int64, bool) {
	raw, ok := e.F[k]
	if !ok {
		return 0, false
	}
	if len(raw) > 0 && (raw[0] == '-' || '0' <= raw[0] && raw[0] <= '9') {
		v, err := strconv.ParseInt(string(raw), 10, 64) // as json.Number.Int64
		return v, err == nil
	}
	var n json.Number
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&n) != nil {
		return 0, false
	}
	v, err := n.Int64()
	return v, err == nil
}

// Bool returns a boolean field.
func (e *Event) Bool(k string) (bool, bool) {
	raw, ok := e.F[k]
	if !ok {
		return false, false
	}
	var b bool
	if json.Unmarshal(raw, &b) != nil {
		return false, false
	}
	return b, true
}

// Big returns a field written as a decimal string (block numbers, rounds).
func (e *Event) Big(k string) *big.Int { return dec(e.Str(k)) }

// Has reports whether the field is present.
func (e *Event) Has(k string) bool { _, ok := e.F[k]; return ok }

// IsNull reports whether the field is present with the value null.
func (e *Event) IsNull(k string) bool {
	raw, ok := e.F[k]
	return ok && string(raw) == "null"
}

// StepIs reports whether the event belongs to step s.
func (e *Event) StepIs(s uint64) bool { return e.Step != nil && *e.Step == s }

// Ref returns a short reference for messages: "<input>:<line>".
func (e *Event) Ref() string { return fmt.Sprintf("%s:%d", e.Input, e.Line) }

// Run is the records of one process of one node, in seq order.
type Run struct {
	Node   string
	ID     string
	Input  string
	Events []*Event
	// FromLog marks a run read from a log file: see Event.FromLog.
	FromLog bool
	// Complete reports, for a run read from logs, that no record is
	// missing: the log shows both consensus modules at trace from its
	// first line on (package logs).
	Complete bool
	// Lost are the seq spans of records the node's writer dropped: the
	// spans of its dropped records ({"type":"dropped","count":N,
	// "from_seq":S}) and the seq gaps they stand for. A checker cannot
	// tell what a lost span held.
	Lost   []Span
	groups map[groupKey][]int
	seg    []int // engine segment of each event
}

// Span is a range of seq, both ends included.
type Span struct{ From, To uint64 }

type groupKey struct {
	seg  int
	step uint64
}

// Input describes one input file.
type Input struct {
	ID        string
	Path      string
	SHA256    string
	Records   int
	FirstWall string
	LastWall  string
	Nodes     []string
}

// NodeInfo is what the streams say about a node.
type NodeInfo struct {
	Address string
	Impl    string
	// Optional reports that the node declared optional behaviours: a
	// non-empty NODE_START "improvements" list, chain rules (Rules) or an
	// "imp" field on any record.
	Optional bool
	// Behaviours are the names in the NODE_START "improvements" lists, in
	// the order first seen, less the chain rules (source chain).
	Behaviours []string
	// Unnamed reports a declaration without a name: an "imp" field on a
	// record or an "improvements" entry without a "name".
	Unnamed bool
	// Rules are the chain-level consensus rules of the node's chain
	// configuration with their activation heights (decimal): every rule of
	// a NODE_START "rule_activations" object, and an "improvements" entry
	// of source chain, which a node lists when the rule is active at its
	// head + 1 and which counts from height 0 when no record gives its
	// activation. When the records give several activations of a rule, the
	// lowest is kept.
	Rules map[string]string
}

// addRule records chain rule name with activation at, keeping the lowest
// activation; an activation that is not a decimal counts as 0.
func (n *NodeInfo) addRule(name, at string) {
	v, ok := new(big.Int).SetString(at, 10)
	if !ok || v.Sign() < 0 {
		v = new(big.Int)
	}
	if n.Rules == nil {
		n.Rules = map[string]string{}
	}
	if cur, seen := n.Rules[name]; seen {
		if c, _ := new(big.Int).SetString(cur, 10); c != nil && c.Cmp(v) <= 0 {
			return
		}
	}
	n.Rules[name] = v.String()
	n.Optional = true
}

// addBehaviour adds name to the node's behaviours once.
func (n *NodeInfo) addBehaviour(name string) {
	for _, b := range n.Behaviours {
		if b == name {
			return
		}
	}
	n.Behaviours = append(n.Behaviours, name)
}

// Set is the event streams of one check.
type Set struct {
	Inputs []Input
	Runs   []*Run
	Nodes  map[string]*NodeInfo
	Errors []string
	// UnknownKinds counts records of kinds this build does not know, except
	// the records of application modules (src "app"), which own their kinds.
	UnknownKinds map[string]int
	drops        map[[2]string][]dropRec // dropped records by node and run
}

// dropRec is a dropped record and where it is.
type dropRec struct {
	span Span
	ref  string
}

// Known kinds of the event vocabulary.
var Known = map[string]bool{
	"NODE_START": true, "NODE_STOP": true, "ENGINE_START": true, "ENGINE_STOP": true, "ROUND_ENTER": true,
	"STATE": true, "TIMER_ARM": true, "TIMER_CANCEL": true, "TIMER_FIRE": true, "PREPREPARE_ACCEPT": true,
	"PROPOSAL_DEFERRED": true, "QUORUM": true, "SEND": true, "RELAY_TARGETS": true, "BACKLOG": true, "EXTRA_SEAL": true,
	"BUILD_REQUEST": true, "BUILD_HANDOVER": true, "BUILD_STARTED": true, "BUILD_FINISHED": true, "PROPOSAL_SUBMITTED": true, "FINALIZE_HANDOVER": true, "NEW_HEAD": true,
	"IMPORT_FAIL": true, "MSG_OUTCOME": true, "EVIDENCE": true, "COMMIT_RESULT": true, "LOG_CONFIG": true,
	"HEALTH": true,
}

var common = map[string]bool{"v": true, "node": true, "run": true, "seq": true, "t_wall": true,
	"t_mono_ns": true, "kind": true, "view": true, "step": true, "engine_run": true, "imp": true, "src": true}

// Expand turns the arguments of --events into files: a directory stands for
// its *.jsonl files in name order.
func Expand(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			out = append(out, p)
			continue
		}
		es, err := os.ReadDir(p)
		if err != nil {
			return nil, err
		}
		var names []string
		for _, e := range es {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			out = append(out, filepath.Join(p, n))
		}
	}
	return out, nil
}

// Load reads event files. Input ids are in-1, in-2, ... in the order of
// files. Malformed lines are reported in Set.Errors and skipped.
func Load(files []string) (*Set, error) {
	s := &Set{Nodes: map[string]*NodeInfo{}, UnknownKinds: map[string]int{}, drops: map[[2]string][]dropRec{}}
	runs := map[[2]string]*Run{}
	for i, path := range files {
		id := fmt.Sprintf("in-%d", i+1)
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		in, err := s.read(f, id, path, runs)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		s.Inputs = append(s.Inputs, in)
	}
	for k, r := range runs {
		sort.SliceStable(r.Events, func(i, j int) bool { return r.Events[i].Seq < r.Events[j].Seq })
		drops := s.drops[k]
		used := make([]bool, len(drops))
		for i := 1; i < len(r.Events); i++ {
			if r.Events[i].Seq == r.Events[i-1].Seq {
				s.Errors = append(s.Errors, fmt.Sprintf("%s: run %s repeats seq %d", r.Events[i].Ref(), r.ID, r.Events[i].Seq))
			} else if r.Events[i].Seq != r.Events[i-1].Seq+1 {
				gap := Span{r.Events[i-1].Seq + 1, r.Events[i].Seq - 1}
				r.Lost = append(r.Lost, gap)
				explained := false
				for j, d := range drops {
					if d.span == gap {
						used[j], explained = true, true
					}
				}
				if !explained {
					s.Errors = append(s.Errors, fmt.Sprintf("%s: run %s skips from seq %d to %d (records missing; judged as lost)", r.Events[i].Ref(), r.ID, r.Events[i-1].Seq, r.Events[i].Seq))
				}
			}
		}
		// A dropped record that matches no gap: the records lost at the
		// end of the run, or a record that does not fit the stream.
		for j, d := range drops {
			if used[j] {
				continue
			}
			if last := r.Events[len(r.Events)-1].Seq; d.span.From > last {
				r.Lost = append(r.Lost, d.span)
			} else {
				s.Errors = append(s.Errors, fmt.Sprintf("%s: dropped record of seq %d..%d matches no gap of run %s; judged as lost", d.ref, d.span.From, d.span.To, r.ID))
				r.Lost = append(r.Lost, d.span)
			}
		}
		delete(s.drops, k)
		r.index()
		s.Runs = append(s.Runs, r)
	}
	var orphans []string
	for k, ds := range s.drops {
		for _, d := range ds {
			orphans = append(orphans, fmt.Sprintf("%s: dropped record of node %s run %s, which has no event record", d.ref, k[0], k[1]))
		}
	}
	sort.Strings(orphans)
	s.Errors = append(s.Errors, orphans...)
	sort.Slice(s.Runs, func(i, j int) bool {
		a, b := s.Runs[i], s.Runs[j]
		if a.Node != b.Node {
			return a.Node < b.Node
		}
		fa, fb := a.Events[0].TWall, b.Events[0].TWall
		if fa != fb {
			return fa < fb
		}
		return a.ID < b.ID
	})
	return s, nil
}

func (s *Set) read(r io.Reader, id, path string, runs map[[2]string]*Run) (Input, error) {
	h := sha256.New()
	br := bufio.NewReaderSize(io.TeeReader(r, h), 1<<20)
	in := Input{ID: id, Path: path}
	nodes := map[string]bool{}
	for no := 1; ; no++ {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			if e := s.parse(line, id, no); e != nil {
				in.Records++
				if in.FirstWall == "" || e.TWall < in.FirstWall {
					in.FirstWall = e.TWall
				}
				if e.TWall > in.LastWall {
					in.LastWall = e.TWall
				}
				nodes[e.Node] = true
				k := [2]string{e.Node, e.Run}
				run := runs[k]
				if run == nil {
					run = &Run{Node: e.Node, ID: e.Run, Input: id}
					runs[k] = run
				}
				run.Events = append(run.Events, e)
				s.note(e)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return in, err
		}
	}
	in.SHA256 = hex.EncodeToString(h.Sum(nil))
	for n := range nodes {
		in.Nodes = append(in.Nodes, n)
	}
	sort.Strings(in.Nodes)
	return in, nil
}

func (s *Set) parse(line []byte, id string, no int) *Event {
	var m map[string]json.RawMessage
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	if err := d.Decode(&m); err != nil {
		s.Errors = append(s.Errors, fmt.Sprintf("%s:%d: not a JSON object: %v", id, no, err))
		return nil
	}
	if t, ok := m["type"]; ok && m["kind"] == nil {
		var d struct {
			Type    string `json:"type"`
			Node    string `json:"node"`
			Run     string `json:"run"`
			Count   uint64 `json:"count"`
			FromSeq uint64 `json:"from_seq"`
		}
		if json.Unmarshal(line, &d) != nil || d.Type != "dropped" || d.Node == "" || d.Run == "" || d.Count == 0 {
			s.Errors = append(s.Errors, fmt.Sprintf("%s:%d: record of type %s that this build does not read", id, no, t))
			return nil
		}
		k := [2]string{d.Node, d.Run}
		s.drops[k] = append(s.drops[k], dropRec{span: Span{d.FromSeq, d.FromSeq + d.Count - 1}, ref: fmt.Sprintf("%s:%d", id, no)})
		return nil
	}
	e := &Event{Input: id, Line: no, F: map[string]json.RawMessage{}}
	var v int
	bad := func(field string) *Event {
		s.Errors = append(s.Errors, fmt.Sprintf("%s:%d: missing or malformed field %s", id, no, field))
		return nil
	}
	if json.Unmarshal(m["v"], &v) != nil {
		return bad("v")
	}
	if v != FormatVersion {
		s.Errors = append(s.Errors, fmt.Sprintf("%s:%d: format version %d is not supported (want %d)", id, no, v, FormatVersion))
		return nil
	}
	if json.Unmarshal(m["node"], &e.Node) != nil || e.Node == "" {
		return bad("node")
	}
	if json.Unmarshal(m["run"], &e.Run) != nil || e.Run == "" {
		return bad("run")
	}
	if json.Unmarshal(m["seq"], &e.Seq) != nil {
		return bad("seq")
	}
	if json.Unmarshal(m["kind"], &e.Kind) != nil || e.Kind == "" {
		return bad("kind")
	}
	_ = json.Unmarshal(m["t_wall"], &e.TWall)
	if json.Unmarshal(m["t_mono_ns"], &e.TMono) != nil {
		return bad("t_mono_ns")
	}
	if raw, ok := m["view"]; ok {
		var vw View
		if json.Unmarshal(raw, &vw) != nil || dec(vw.Seq) == nil || dec(vw.Round) == nil {
			return bad("view")
		}
		e.View = &vw
	}
	if raw, ok := m["step"]; ok {
		var st uint64
		if json.Unmarshal(raw, &st) != nil {
			return bad("step")
		}
		e.Step = &st
	}
	if raw, ok := m["imp"]; ok {
		_ = json.Unmarshal(raw, &e.Imp)
	}
	if raw, ok := m["src"]; ok {
		_ = json.Unmarshal(raw, &e.Src)
	}
	if raw, ok := m["engine_run"]; ok {
		var generation *uint64
		if json.Unmarshal(raw, &generation) != nil || generation == nil {
			return bad("engine_run")
		}
	}
	for k, raw := range m {
		// Keep the legacy field accessor for engine generation even though
		// newer event schemas classify it as a common field.
		if !common[k] || k == "engine_run" {
			e.F[k] = raw
		}
	}
	return e
}

func (s *Set) note(e *Event) {
	if !Known[e.Kind] && e.Src != "app" {
		s.UnknownKinds[e.Kind]++
	}
	n := s.Nodes[e.Node]
	if n == nil {
		n = &NodeInfo{Address: e.Node}
		s.Nodes[e.Node] = n
	}
	n.declare(e)
}

// RunNode returns what node declared in its run with the ID run: the
// NODE_START records and imp fields of that node's runs with the ID. It
// reports false when none of those runs has a NODE_START record, so that
// the run's declarations are not known.
func (s *Set) RunNode(node, run string) (*NodeInfo, bool) {
	n := &NodeInfo{Address: node}
	started := false
	for _, r := range s.Runs {
		if r.Node != node || r.ID != run {
			continue
		}
		for _, e := range r.Events {
			n.declare(e)
			started = started || e.Kind == "NODE_START"
		}
	}
	return n, started
}

// declare adds the declarations of e to the node.
func (n *NodeInfo) declare(e *Event) {
	if len(e.Imp) > 0 {
		n.Optional, n.Unnamed = true, true
	}
	if e.Kind == "NODE_START" {
		if impl := e.Str("impl"); impl != "" {
			n.Impl = impl
		}
		// An activation that is not a decimal string counts as 0.
		var activations map[string]json.RawMessage
		if raw, ok := e.F["rule_activations"]; ok && json.Unmarshal(raw, &activations) == nil {
			for name, raw := range activations {
				var at string
				_ = json.Unmarshal(raw, &at)
				n.addRule(name, at)
			}
		}
		if raw, ok := e.F["improvements"]; ok {
			var list []json.RawMessage
			if json.Unmarshal(raw, &list) == nil && len(list) > 0 {
				n.Optional = true
				for _, it := range list {
					var b struct {
						Name   string `json:"name"`
						Source string `json:"source"`
					}
					if json.Unmarshal(it, &b) != nil || b.Name == "" {
						n.Unnamed = true
						continue
					}
					if b.Source == "chain" {
						if _, given := activations[b.Name]; !given {
							n.addRule(b.Name, "0")
						}
						continue
					}
					n.addBehaviour(b.Name)
				}
			}
		}
	}
}

// Add adds a run read elsewhere (package logs) with its input; its events
// are in order.
func (s *Set) Add(in Input, r *Run) {
	s.Inputs = append(s.Inputs, in)
	for _, e := range r.Events {
		s.note(e)
	}
	r.index()
	s.Runs = append(s.Runs, r)
}

// Merge adds the inputs, runs, nodes and errors of o, whose input ids must
// differ from s's.
func (s *Set) Merge(o *Set) {
	s.Inputs = append(s.Inputs, o.Inputs...)
	s.Runs = append(s.Runs, o.Runs...)
	s.Errors = append(s.Errors, o.Errors...)
	for k, n := range o.Nodes {
		if cur := s.Nodes[k]; cur == nil {
			s.Nodes[k] = n
		} else {
			cur.Optional = cur.Optional || n.Optional
			cur.Unnamed = cur.Unnamed || n.Unnamed
			for _, b := range n.Behaviours {
				cur.addBehaviour(b)
			}
			for name, at := range n.Rules {
				cur.addRule(name, at)
			}
			if cur.Impl == "" {
				cur.Impl = n.Impl
			}
		}
	}
	for k, n := range o.UnknownKinds {
		s.UnknownKinds[k] += n
	}
}

// index assigns engine segments and step groups. A segment ends with an
// ENGINE_STOP record; step numbers restart in the next engine run.
func (r *Run) index() {
	r.groups = map[groupKey][]int{}
	r.seg = make([]int, len(r.Events))
	seg := 0
	for i, e := range r.Events {
		r.seg[i] = seg
		if e.Step != nil {
			k := groupKey{seg, *e.Step}
			r.groups[k] = append(r.groups[k], i)
		}
		if e.Kind == "ENGINE_STOP" {
			seg++
		}
	}
}

// StepOf returns the indices of the events of the step of event i, in
// order, or nil when event i belongs to no step.
func (r *Run) StepOf(i int) []int {
	e := r.Events[i]
	if e.Step == nil {
		return nil
	}
	return r.groups[groupKey{r.seg[i], *e.Step}]
}

// Segment returns the engine segment of event i.
func (r *Run) Segment(i int) int { return r.seg[i] }
