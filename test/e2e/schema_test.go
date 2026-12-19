package e2e

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	eventschema "github.com/0xmhha/wbft/observe/event/schema"
)

// TestEventSchemaCopyIsPinnedWbftSchema: the event schema the inspector keeps
// for its own tests (internal/events/testdata/events-v1.json, with the wbft
// commit in events-v1.ref) is byte-identical to the schema of the wbft
// pinned in go.mod. A wbft change to a record kind, a field or a value, such
// as a new HEALTH record, then fails here until the copy is updated.
func TestEventSchemaCopyIsPinnedWbftSchema(t *testing.T) {
	copied, err := os.ReadFile(filepath.Join(repoRoot, "internal", "events", "testdata", "events-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if want := eventschema.File(); !bytes.Equal(copied, want) {
		t.Fatalf("internal/events/testdata/events-v1.json (%d bytes) differs from the schema of the pinned wbft (%d bytes); copy observe/event/schema/events-v1.json and update events-v1.ref", len(copied), len(want))
	}
}
