package timer

import (
	"slices"

	"github.com/0xmhha/wbft-inspector/internal/check"
)

// hostRecords holds when the nodes of one host recorded events, on the wall
// clock they share.
type hostRecords struct {
	at   []int64 // the times of all records, sorted
	runs []hostRun
}

// hostRun is the time of a run that lost no records.
type hostRun struct {
	node        string
	first, last int64
}

// newHostRecords returns the records of in, or nil when the clock model does
// not say that the nodes are on one host.
func newHostRecords(in *check.Inputs) *hostRecords {
	if in.Clock.Model != "shared-host" {
		return nil
	}
	h := &hostRecords{}
	for _, r := range in.Events.Runs {
		n := len(h.at)
		for _, e := range r.Events {
			if t, ok := wallNs(e); ok {
				h.at = append(h.at, t)
			}
		}
		if own := h.at[n:]; len(own) > 0 && len(r.Lost) == 0 {
			h.runs = append(h.runs, hostRun{r.Node, slices.Min(own), slices.Max(own)})
		}
	}
	slices.Sort(h.at)
	return h
}

// silent reports whether no node recorded anything from the time from to the
// time to, both included, while at least two nodes ran. The silence of one
// node does not tell a host that stood still from a node that is slow.
func (h *hostRecords) silent(from, to int64) bool {
	if h == nil || from > to {
		return false
	}
	nodes := map[string]bool{}
	for _, r := range h.runs {
		if r.first < from && r.last > to {
			nodes[r.node] = true
		}
	}
	i, _ := slices.BinarySearch(h.at, from)
	return len(nodes) >= 2 && (i == len(h.at) || h.at[i] > to)
}
