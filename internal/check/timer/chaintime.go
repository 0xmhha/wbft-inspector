package timer

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/0xmhha/wbft-inspector/internal/check"
	"github.com/0xmhha/wbft-inspector/internal/events"
)

// chainTimes is what the event streams of a check say about the header
// times of blocks: the time and number of each block some node accepted as
// a proposal (PREPREPARE_ACCEPT block_time, and the sequence of its view,
// which equals the block number of an accepted proposal), and the hashes
// the nodes decided or took as their head at each height (FINALIZE_HANDOVER
// and NEW_HEAD).
type chainTimes struct {
	blocks map[string]*blockTime      // block hash (lower case) -> what accepts said
	heads  map[string]map[string]bool // number -> decided or head hashes
}

// blockTime is the header time and number of a block, with the record that
// gave them, and whether two records disagree.
type blockTime struct {
	time     int64 // Unix seconds
	number   string
	from     *events.Event
	conflict *events.Event
}

func newChainTimes(in *check.Inputs) *chainTimes {
	c := &chainTimes{blocks: map[string]*blockTime{}, heads: map[string]map[string]bool{}}
	if in.Events == nil {
		return c
	}
	for _, r := range in.Events.Runs {
		for _, e := range r.Events {
			switch e.Kind {
			case "PREPREPARE_ACCEPT":
				t, ok := e.Int("block_time")
				h := strings.ToLower(e.Str("digest"))
				if !ok || h == "" || e.View == nil {
					continue
				}
				b := c.blocks[h]
				if b == nil {
					c.blocks[h] = &blockTime{time: t, number: e.View.Seq, from: e}
				} else if b.conflict == nil && (b.time != t || b.number != e.View.Seq) {
					b.conflict = e
				}
			case "FINALIZE_HANDOVER", "NEW_HEAD":
				n, h := e.Str("number"), strings.ToLower(e.Str("hash"))
				if n == "" || h == "" {
					continue
				}
				if c.heads[n] == nil {
					c.heads[n] = map[string]bool{}
				}
				c.heads[n][h] = true
			}
		}
	}
	return c
}

// block returns what the accepted proposals say about block hash, or nil.
func (c *chainTimes) block(hash string) *blockTime { return c.blocks[strings.ToLower(hash)] }

// headTime returns the header time of the block the nodes decided or took
// as head at height n. why is empty when it is known; otherwise it says
// what is missing, and inconsistent reports two hashes at the height or two
// times of the block.
func (c *chainTimes) headTime(n string) (t int64, from *events.Event, why string, inconsistent bool) {
	hashes := make([]string, 0, len(c.heads[n]))
	for h := range c.heads[n] {
		hashes = append(hashes, h)
	}
	sort.Strings(hashes)
	switch len(hashes) {
	case 0:
		return 0, nil, "no node of the input decided or imported block " + n, false
	case 1:
	default:
		return 0, nil, fmt.Sprintf("the input holds %d different blocks at height %s", len(hashes), n), true
	}
	b := c.block(hashes[0])
	switch {
	case b == nil:
		return 0, nil, "no node of the input accepted block " + n + " (" + hashes[0] + ") as a proposal, so its header time is unknown", false
	case b.conflict != nil:
		return 0, nil, "two accepted proposals of block " + hashes[0] + " carry different times or sequences", true
	}
	return b.time, b.from, "", false
}

// wallNs returns the wall-clock time of a record in Unix nanoseconds.
func wallNs(e *events.Event) (int64, bool) {
	t, err := time.Parse(time.RFC3339Nano, e.TWall)
	if err != nil {
		return 0, false
	}
	return t.UnixNano(), true
}

// wallTime writes a time of wallNs as the records do.
func wallTime(ns int64) string { return time.Unix(0, ns).UTC().Format(time.RFC3339Nano) }
