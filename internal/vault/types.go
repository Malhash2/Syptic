package vault

import "time"

// Source describes how a secret entered the vault.
type Source string

const (
	SourceManual   Source = "manual"
	SourceDetected Source = "detected"
)

// Secret is a single key-value pair stored encrypted in the vault.
// Uniquely identified by Key + Profile + Project + Environment.
type Secret struct {
	Key         string    `json:"key"`
	Value       string    `json:"value"`
	Profile     string    `json:"profile"`
	Project     string    `json:"project"`
	Environment string    `json:"environment"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Source      Source    `json:"source"`
}
