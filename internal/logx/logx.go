// Package logx provides structured, leveled logging with secret redaction.
// Every log line is written both to the live console sink (if attached) and to
// a campaign JSONL log file, so the execution record is durable and machine
// readable while remaining human-friendly on screen.
package logx

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Level is a syslog-style severity.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "DEBUG"
	case LevelInfo:
		return "INFO"
	case LevelWarn:
		return "WARN"
	case LevelError:
		return "ERROR"
	default:
		return "INFO"
	}
}

// ParseLevel maps a verbosity mode name to a minimum level.
func ParseLevel(mode string) Level {
	switch strings.ToLower(mode) {
	case "debug":
		return LevelDebug
	case "verbose":
		return LevelDebug
	case "normal":
		return LevelInfo
	default:
		return LevelInfo
	}
}

// Entry is a single structured log record.
type Entry struct {
	Time    time.Time      `json:"time"`
	Level   string         `json:"level"`
	Task    string         `json:"task,omitempty"`
	Message string         `json:"message"`
	Fields  map[string]any `json:"fields,omitempty"`
}

// Sink receives already-redacted entries for live display.
type Sink interface {
	Emit(Entry)
}

// Logger writes redacted structured logs to a file and an optional sink.
type Logger struct {
	mu       sync.Mutex
	w        io.Writer
	file     *os.File
	sink     Sink
	min      Level
	redactor *Redactor
}

// New creates a Logger writing JSONL to path. min is the minimum level emitted
// to the sink (the file always records everything from Debug up).
func New(path string, min Level, r *Redactor) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Logger{w: f, file: f, min: min, redactor: r}, nil
}

// NewWriter creates a Logger writing to an arbitrary writer (used in tests).
func NewWriter(w io.Writer, min Level, r *Redactor) *Logger {
	return &Logger{w: w, min: min, redactor: r}
}

// SetSink attaches a live display sink.
func (l *Logger) SetSink(s Sink) {
	l.mu.Lock()
	l.sink = s
	l.mu.Unlock()
}

// SetMinLevel adjusts the sink's minimum level (file always gets everything).
func (l *Logger) SetMinLevel(min Level) {
	l.mu.Lock()
	l.min = min
	l.mu.Unlock()
}

// Close flushes and closes the underlying file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

func (l *Logger) log(level Level, task, msg string, fields map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.redactor != nil {
		msg = l.redactor.Redact(msg)
		for k, v := range fields {
			if s, ok := v.(string); ok {
				fields[k] = l.redactor.Redact(s)
			}
		}
	}

	e := Entry{Time: time.Now(), Level: level.String(), Task: task, Message: msg, Fields: fields}

	// File always records from Debug up.
	if l.w != nil {
		if b, err := json.Marshal(e); err == nil {
			_, _ = l.w.Write(append(b, '\n'))
		}
	}
	// Sink respects the configured minimum level.
	if l.sink != nil && level >= l.min {
		l.sink.Emit(e)
	}
}

func (l *Logger) Debug(msg string, f ...map[string]any) { l.log(LevelDebug, "", msg, merge(f)) }
func (l *Logger) Info(msg string, f ...map[string]any)  { l.log(LevelInfo, "", msg, merge(f)) }
func (l *Logger) Warn(msg string, f ...map[string]any)  { l.log(LevelWarn, "", msg, merge(f)) }
func (l *Logger) Error(msg string, f ...map[string]any) { l.log(LevelError, "", msg, merge(f)) }

// Task-scoped variants.
func (l *Logger) TDebug(task, msg string, f ...map[string]any) {
	l.log(LevelDebug, task, msg, merge(f))
}
func (l *Logger) TInfo(task, msg string, f ...map[string]any) { l.log(LevelInfo, task, msg, merge(f)) }
func (l *Logger) TWarn(task, msg string, f ...map[string]any) { l.log(LevelWarn, task, msg, merge(f)) }
func (l *Logger) TError(task, msg string, f ...map[string]any) {
	l.log(LevelError, task, msg, merge(f))
}

func merge(fs []map[string]any) map[string]any {
	if len(fs) == 0 {
		return nil
	}
	out := map[string]any{}
	for _, f := range fs {
		for k, v := range f {
			out[k] = v
		}
	}
	return out
}

// F is a convenience constructor for structured fields.
func F(kv ...any) map[string]any {
	m := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok {
			k = fmt.Sprint(kv[i])
		}
		m[k] = kv[i+1]
	}
	return m
}
