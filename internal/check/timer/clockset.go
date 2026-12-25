package timer

import (
	"fmt"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
)

// clockSet returns how far the node's wall clock was set from record a to
// record b of one run, in nanoseconds: negative when it was set back, and 0
// when it moved against the monotonic clock by no more than the margin.
func clockSet(c check.Clock, a, b *events.Event) int64 {
	d, ok := wallJump(a, b)
	if margin := int64(c.Margin * 1e6); !ok || (d <= margin && -d <= margin) {
		return 0
	}
	return d
}

// clockSetIn is clockSet from record i to the next record of a later time.
// The records of a step carry the time the step began, so a node that read
// its wall clock during the step of record i may have read the clock as it
// was after the change.
func clockSetIn(c check.Clock, r *events.Run, i int) int64 {
	for _, e := range r.Events[i+1:] {
		if e.TMono > r.Events[i].TMono {
			return clockSet(c, r.Events[i], e)
		}
	}
	return 0
}

// setBy says how far the wall clock was set.
func setBy(d int64) string {
	return fmt.Sprintf("the node's wall clock was set by %+d ms", d/1_000_000)
}
