package sources

import "context"

type Query struct {
	Query string
	Limit int
}

// Agent fans out a query to one upstream search engine and streams results
// on the returned channel. Implementations must honor ctx during channel
// sends so cancellation does not leak the producer goroutine.
type Agent interface {
	Query(ctx context.Context, session *Session, query *Query) (chan Result, error)
	Name() string
}

// SendResult delivers r on ch unless ctx is cancelled first. It returns
// false when the caller should stop producing, freeing producer goroutines
// blocked on send when no reader remains downstream.
func SendResult(ctx context.Context, ch chan<- Result, r Result) bool {
	select {
	case <-ctx.Done():
		return false
	case ch <- r:
		return true
	}
}

// LimitReached reports whether a query has collected as many results as it
// asked for. A limit of zero means no limit: it is the zero value of
// Options.Limit, and a library caller that leaves it unset expects every
// result, not the first page.
func LimitReached(limit, collected int) bool {
	return limit > 0 && collected >= limit
}
