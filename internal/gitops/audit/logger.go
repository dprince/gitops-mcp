/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package audit emits structured JSON audit events for every MCP request and
// policy decision without recording bearer tokens, private keys, or secrets.
package audit

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

// Event represents a single structured audit record.
type Event struct {
	Timestamp             string `json:"timestamp"`
	CorrelationID         string `json:"correlationId"`
	AssistantSA           string `json:"assistantServiceAccount,omitempty"`
	Method                string `json:"method"`
	Tool                  string `json:"tool,omitempty"`
	Environment           string `json:"environment,omitempty"`
	ReadinessReportDigest string `json:"readinessReportDigest,omitempty"`
	Decision              string `json:"decision"`
	Reason                string `json:"reason,omitempty"`
	Branch                string `json:"branch,omitempty"`
	CommitSHA             string `json:"commitSha,omitempty"`
	ProposalRef           string `json:"proposalRef,omitempty"`
	DurationMS            int64  `json:"durationMs"`
}

// Logger writes newline-delimited JSON audit events safely across goroutines.
type Logger struct {
	mu  sync.Mutex
	out io.Writer
}

// NewLogger creates an audit logger writing to out (defaults to os.Stdout).
func NewLogger(out io.Writer) *Logger {
	if out == nil {
		out = os.Stdout
	}
	return &Logger{out: out}
}

// NewCorrelationID returns a random 16-byte hex correlation identifier.
func NewCorrelationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return hex.EncodeToString([]byte(time.Now().UTC().Format("20060102150405.000000000")))
	}
	return hex.EncodeToString(b[:])
}

// Log writes an audit event as a single JSON line.
func (l *Logger) Log(ev Event) {
	if l == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if ev.CorrelationID == "" {
		ev.CorrelationID = NewCorrelationID()
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.out.Write(append(data, '\n'))
}
