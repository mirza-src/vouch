package channel

import (
	"context"

	"github.com/mirza-src/vouch/internal/protocol"
)

// DecisionFunc is invoked by a channel when a human makes a decision on a pending request.
type DecisionFunc func(decision protocol.Decision, reason string)

// Channel delivers interactive approval requests to a human (e.g. Telegram, PWA, webhook)
// and invokes onDecision when the user responds.
type Channel interface {
	// Name returns a short identifier for this channel (e.g. "telegram").
	Name() string
	// SendApproval dispatches an approval request to the channel.
	// Implementations should invoke onDecision at most once when a decision arrives,
	// and stop waiting if ctx is cancelled.
	SendApproval(ctx context.Context, req protocol.Request, onDecision DecisionFunc) error
}
