// Package operation carries the spec and result types the tools exchange.
// Anomis keeps only the shape the security tools need; the durable
// operation machinery stays in the bot.
package operation

import "context"

// Spec describes work to be done.
type Spec struct {
	Type string         `json:"type"`
	Args map[string]any `json:"args,omitempty"`
}

// Status tracks the lifecycle of an operation.
type Status string

const (
	StatusPending   Status = "pending"
	StatusRunning   Status = "running"
	StatusCompleted Status = "completed"
	StatusFailed    Status = "failed"
	StatusCanceled  Status = "canceled"
)

// Operation is the unit of durable work.
type Operation struct {
	ID     string `json:"id"`
	Spec   Spec   `json:"spec"`
	Status Status `json:"status"`
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
}

// ToolRunner allows tools to be executed by an operation manager.
type ToolRunner interface {
	RunTool(ctx context.Context, spec Spec) (string, error)
}

// ContextRunner is the form a tool run takes when the caller carries its
// own context.
type ContextRunner interface {
	RunContext(ctx context.Context, spec Spec) (string, error)
}
