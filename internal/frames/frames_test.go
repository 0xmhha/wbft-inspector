package frames

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const fixture = "../../testdata/frames/wbft-kvstore"

func TestExplicitWriteResultDoesNotInventLegacySuccess(t *testing.T) {
	for _, tc := range []struct {
		name            string
		value           any
		dir, writeError string
		valid           bool
	}{
		{"success", "ok", "out", "", true},
		{"failed", "error", "out", "error", true},
		{"unattached", "not_attached", "out", "not_attached", true},
		{"unknown", "queued", "out", "", false},
		{"null", nil, "out", "", false},
		{"contradiction", "ok", "out", "error", false},
		{"received", "ok", "in", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := copyFixture(t)
			editLines(t, dir, first(func(r map[string]any) bool { return r["type"] == "frame" && r["dir"] == tc.dir }, func(r map[string]any) {
				r["write_result"] = tc.value
				delete(r, "write_error")
				if tc.writeError != "" {
					r["write_error"] = tc.writeError
				}
			}))
			d, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			if (len(Validate(d).Problems) == 0) != tc.valid {
				t.Fatal("incorrect explicit write validation", Validate(d).Problems)
			}
		})
	}
	d, err := Load(fixture)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range d.Records {
		if r.Type == "frame" && r.Dir == "out" && r.WriteResult != "" {
			t.Fatal("legacy absence inferred as success")
		}
	}
}

// TestFixture validates a dump the wbft node wrote: every rule holds,
// including the payload hashes and the dedup keys of every frame.
func TestFixture(t *testing.T) {
	d, err := Load(fixture)
	if err != nil {
		t.Fatal(err)
	}
	res := Validate(d)
	if len(res.Problems) != 0 {
		t.Fatalf("problems %q", res.Problems)
	}
	if res.Files != 1 || res.Records["frame"] == 0 || res.Records["outcome"] == 0 || res.Records["conn"] == 0 || res.Payloads == 0 {
		t.Fatalf("result %+v", res)
	}
}

// copyFixture copies the fixture into a temporary directory.
func copyFixture(t *testing.T) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(fixture, func(path string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(fixture, path)
		if e.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// TestPayloadFilesReadOnce: a dump keeps the payload files it read, with
// their errors, and Payload gives each caller its own copy.
func TestPayloadFilesReadOnce(t *testing.T) {
	dir := copyFixture(t)
	d, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	var recs []*Record
	for _, r := range d.Records {
		if r.Type == "frame" && r.Payload != "" && (len(recs) == 0 || r.Payload != recs[0].Payload) {
			recs = append(recs, r)
		}
	}
	missing := filepath.Join(dir, "payloads", recs[1].Payload[:2], recs[1].Payload)
	if err := os.Remove(missing); err != nil {
		t.Fatal(err)
	}
	problems := len(Validate(d).Problems)
	if problems == 0 {
		t.Fatal("a missing payload file is no problem")
	}
	b, err := d.Payload(recs[0])
	if err != nil || len(b) == 0 {
		t.Fatal(err)
	}
	want := bytes.Clone(b)
	if err := os.RemoveAll(filepath.Join(dir, "payloads")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(missing), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(missing, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if n := len(Validate(d).Problems); n != problems {
		t.Errorf("%d problems after the files were read, want %d", n, problems)
	}
	got, err := d.Payload(recs[0])
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("payload after the files were read: %x, %v", got, err)
	}
	got[0]++
	if again, _ := d.Payload(recs[0]); !bytes.Equal(again, want) {
		t.Error("a caller changed the payload of the dump")
	}
	if _, err := d.Payload(recs[1]); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("payload of the missing file: %v", err)
	}
}

// TestValidatedOnce: Validated keeps its result, and Validate reads the dump
// each time.
func TestValidatedOnce(t *testing.T) {
	d, err := Load(fixture)
	if err != nil {
		t.Fatal(err)
	}
	first := d.Validated()
	if !reflect.DeepEqual(first, Validate(d)) || len(first.Problems) != 0 {
		t.Fatalf("Validated %+v, Validate %+v", first, Validate(d))
	}
	d.Malformed = append(d.Malformed, "a line")
	if d.Validated() != first {
		t.Error("Validated read the dump again")
	}
	if len(Validate(d).Problems) == 0 {
		t.Error("Validate returned the kept result")
	}
}

// editLines rewrites the frame file: f gets each record as a map and its
// line index and returns the record to write, or nil to drop the line.
func editLines(t *testing.T, dir string, f func(i int, r map[string]any) map[string]any) {
	t.Helper()
	names, _ := filepath.Glob(filepath.Join(dir, "frames-*.jsonl"))
	b, err := os.ReadFile(names[0])
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var r map[string]any
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatal(err)
		}
		if r = f(i, r); r == nil {
			continue
		}
		nb, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(nb))
	}
	if err := os.WriteFile(names[0], []byte(strings.Join(out, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// first returns a matcher that changes only the first record matching ok.
func first(ok func(r map[string]any) bool, change func(r map[string]any)) func(int, map[string]any) map[string]any {
	done := false
	return func(_ int, r map[string]any) map[string]any {
		if !done && ok(r) {
			done = true
			change(r)
		}
		return r
	}
}

func isType(typ string) func(map[string]any) bool {
	return func(r map[string]any) bool { return r["type"] == typ }
}

func isFrame(dir string) func(map[string]any) bool {
	return func(r map[string]any) bool { return r["type"] == "frame" && r["dir"] == dir }
}

// TestValidateFinds changes the fixture in one way at a time and expects
// the matching problem.
func TestValidateFinds(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(t *testing.T, dir string)
		want string
	}{
		{"wrong dedup key", func(t *testing.T, dir string) {
			editLines(t, dir, first(isFrame("in"), func(r map[string]any) { r["dedup_key"] = "0x" + strings.Repeat("ab", 32) }))
		}, "the payload's is"},
		{"wrong size", func(t *testing.T, dir string) {
			editLines(t, dir, first(isFrame("out"), func(r map[string]any) { r["size"] = 1 }))
		}, "size 1, payload has"},
		{"changed payload file", func(t *testing.T, dir string) {
			var sum string
			editLines(t, dir, first(isFrame("in"), func(r map[string]any) { sum = r["payload_sha256"].(string) }))
			p := filepath.Join(dir, "payloads", sum[:2], sum)
			b, _ := os.ReadFile(p)
			b[0] ^= 1
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "has sha256"},
		{"missing payload file", func(t *testing.T, dir string) {
			editLines(t, dir, first(isFrame("in"), func(r map[string]any) { r["payload_sha256"] = strings.Repeat("0", 64) }))
		}, "payload file:"},
		{"outcome of a sent frame", func(t *testing.T, dir string) {
			var seq any
			editLines(t, dir, first(isFrame("out"), func(r map[string]any) { seq = r["seq"] }))
			editLines(t, dir, first(func(r map[string]any) bool { return r["type"] == "outcome" && r["of"] != nil },
				func(r map[string]any) { r["of"] = seq }))
		}, "is not a received frame of the run"},
		{"duplicate seq", func(t *testing.T, dir string) {
			var seq any
			editLines(t, dir, first(isType("conn"), func(r map[string]any) { seq = r["seq"] }))
			editLines(t, dir, first(isType("outcome"), func(r map[string]any) { r["seq"] = seq }))
		}, "also at"},
		{"close by self without a cause", func(t *testing.T, dir string) {
			editLines(t, dir, first(isType("conn"), func(r map[string]any) { r["event"], r["by"] = "closed", "self" }))
		}, `closed by self with cause ""`},
		{"unknown closer", func(t *testing.T, dir string) {
			editLines(t, dir, first(isType("conn"), func(r map[string]any) { r["event"], r["by"] = "closed", "them" }))
		}, `closed by "them"`},
		{"cause of a close by the peer", func(t *testing.T, dir string) {
			editLines(t, dir, first(isType("conn"), func(r map[string]any) { r["event"], r["by"], r["cause"] = "closed", "peer", "frame" }))
		}, `closed by "peer" with cause "frame"`},
		{"of on a close for no frame", func(t *testing.T, dir string) {
			var seq any
			editLines(t, dir, first(isFrame("in"), func(r map[string]any) { seq = r["seq"] }))
			editLines(t, dir, first(isType("conn"), func(r map[string]any) {
				r["event"], r["by"], r["cause"], r["of"] = "closed", "self", "queue_overflow", seq
			}))
		}, `closed with cause "queue_overflow" and of`},
		{"close naming a sent frame", func(t *testing.T, dir string) {
			var seq any
			editLines(t, dir, first(isFrame("out"), func(r map[string]any) { seq = r["seq"] }))
			editLines(t, dir, first(isType("conn"), func(r map[string]any) {
				r["event"], r["by"], r["cause"], r["of"] = "closed", "self", "frame", seq
			}))
		}, "is not a received frame of the run"},
		{"unknown outcome", func(t *testing.T, dir string) {
			editLines(t, dir, first(isFrame("in"), func(r map[string]any) { r["outcome"] = "ACCEPTED" }))
		}, `outcome "ACCEPTED"`},
		{"sent frame with an outcome", func(t *testing.T, dir string) {
			editLines(t, dir, first(isFrame("out"), func(r map[string]any) { r["outcome"] = "PENDING" }))
		}, "sent frame with an outcome"},
		{"relay without relay_of", func(t *testing.T, dir string) {
			editLines(t, dir, first(isFrame("out"), func(r map[string]any) { r["cause"] = "relay" }))
		}, `cause "relay" with relay_of`},
		{"missing common field", func(t *testing.T, dir string) {
			editLines(t, dir, first(isType("conn"), func(r map[string]any) { delete(r, "t_mono_ns") }))
		}, "without t_mono_ns"},
		{"other node in the file", func(t *testing.T, dir string) {
			editLines(t, dir, first(isType("outcome"), func(r map[string]any) { r["node"] = "0x" + strings.Repeat("11", 20) }))
		}, "in a file of node"},
		{"bad time", func(t *testing.T, dir string) {
			editLines(t, dir, first(isType("conn"), func(r map[string]any) { r["t_wall"] = "yesterday" }))
		}, "is not RFC 3339"},
		{"unknown type", func(t *testing.T, dir string) {
			editLines(t, dir, first(isType("conn"), func(r map[string]any) { r["type"] = "note" }))
		}, `unknown type "note"`},
		{"malformed line", func(t *testing.T, dir string) {
			names, _ := filepath.Glob(filepath.Join(dir, "frames-*.jsonl"))
			f, err := os.OpenFile(names[0], os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString("{not json\n")
			_ = f.Close()
		}, "invalid character"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := copyFixture(t)
			tc.edit(t, dir)
			d, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			res := Validate(d)
			if len(res.Problems) == 0 || !strings.Contains(strings.Join(res.Problems, "\n"), tc.want) {
				t.Fatalf("problems %q, want one with %q", res.Problems, tc.want)
			}
		})
	}
}

// TestValidateAcceptsEveryCloseCause: a close by the node may carry each cause
// the wbft transport reports (p2p/transport: the Close causes), among them
// invalid_signatures, for a peer disconnected under the disconnect_invalid_signers
// option. Only frame and engine_stopped closes name a frame (of).
func TestValidateAcceptsEveryCloseCause(t *testing.T) {
	for _, cause := range []string{"engine_stopped", "queue_overflow", "replaced", "write_error", "shutdown", "other", "invalid_signatures"} {
		t.Run(cause, func(t *testing.T) {
			dir := copyFixture(t)
			editLines(t, dir, first(isType("conn"), func(r map[string]any) { r["event"], r["by"], r["cause"] = "closed", "self", cause }))
			d, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			if res := Validate(d); len(res.Problems) != 0 {
				t.Fatalf("problems %q", res.Problems)
			}
		})
	}
}

// TestRecordsShareFieldSets: records with the same fields share one set, and
// a set holds the names of its line, also in a file with more than 64 names.
func TestRecordsShareFieldSets(t *testing.T) {
	d := newSharedData()
	line := func(names ...string) (*Record, map[string]json.RawMessage) {
		f := map[string]json.RawMessage{}
		for _, n := range names {
			f[n] = json.RawMessage("1")
		}
		r := &Record{}
		d.share(r, f)
		return r, f
	}
	var all []string
	for i := range 70 {
		all = append(all, fmt.Sprintf("f%d", i))
	}
	lines := [][]string{{"a", "b"}, {"b", "a"}, {"a"}, {}, {"a", "b", "c"}, all, {"a", "b"}}
	for _, n := range all {
		lines = append(lines, []string{n})
	}
	for i, names := range lines {
		r, f := line(names...)
		if len(r.present) != len(f) {
			t.Errorf("%v: %d names, want %d", names, len(r.present), len(f))
		}
		for n := range f {
			if !r.Has(n) {
				t.Errorf("%v: %s is missing", names, n)
			}
		}
		if i == 4 && len(d.sets) != 4 {
			t.Errorf("%d sets, want one for each of a+b, a, none and a+b+c", len(d.sets))
		}
	}
}

// TestLoadEmpty refuses a directory without frame files.
func TestLoadEmpty(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("no error")
	}
}
