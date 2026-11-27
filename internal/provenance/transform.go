package provenance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// TransformOptions is intentionally a finite data-only instruction set. No
// worker-supplied code, expressions, templates or model output are executed.
type TransformOptions struct {
	Fields      []string `json:"fields,omitempty"`
	Redact      []string `json:"redact,omitempty"`
	FilterField string   `json:"filter_field,omitempty"`
	FilterValue string   `json:"filter_value,omitempty"`
	MaxBytes    int      `json:"max_bytes,omitempty"`
}

// ExecuteTransform computes bytes inside the trusted runtime, then registers a
// child retaining every parent and its classification. Revalidation at child
// registration rejects a parent that expired while transformation was running.
func (s *Store) ExecuteTransform(parentHandles []string, transform TransformationType, contextID string, options TransformOptions, ttl time.Duration, policyVersion int) (*Object, error) {
	if len(parentHandles) == 0 || len(parentHandles) > maxParents || len(options.Fields) > maxParents || len(options.Redact) > maxParents {
		return nil, fmt.Errorf("provenance: invalid transformation bounds")
	}
	var bodies [][]byte
	total := 0
	for _, id := range parentHandles {
		body, err := s.ResolveContent(id, contextID)
		if err != nil {
			return nil, err
		}
		total += len(body)
		if total > maxContentBytes {
			return nil, fmt.Errorf("provenance: transformation input limit exceeded")
		}
		bodies = append(bodies, body)
	}
	var output []byte
	var err error
	switch transform {
	case TransformConcat:
		output = bytes.Join(bodies, []byte("\n"))
	case TransformProject:
		if len(bodies) != 1 || len(options.Fields) == 0 {
			return nil, fmt.Errorf("provenance: field projection requires one JSON object and explicit fields")
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(bodies[0], &object); err != nil || object == nil {
			return nil, fmt.Errorf("provenance: field projection requires a JSON object")
		}
		projected := make(map[string]json.RawMessage)
		for _, field := range options.Fields {
			value, exists := object[field]
			if !exists || field == "" || len(field) > 4096 {
				return nil, fmt.Errorf("provenance: field projection selected an unknown field")
			}
			if _, duplicate := projected[field]; duplicate {
				return nil, fmt.Errorf("provenance: duplicate projection field")
			}
			projected[field] = value
		}
		output, err = json.Marshal(projected)
	case TransformRedact:
		if len(bodies) != 1 || len(options.Redact) == 0 || !utf8.Valid(bodies[0]) {
			return nil, fmt.Errorf("provenance: redaction requires one UTF-8 input and explicit literals")
		}
		text := string(bodies[0])
		for _, literal := range options.Redact {
			if literal == "" || len(literal) > 4096 {
				return nil, fmt.Errorf("provenance: invalid redaction literal")
			}
			// The fixed replacement can expand very small literals. Check after
			// each bounded pass rather than permit unbounded intermediate data.
			if len(text)+strings.Count(text, literal)*(len("[REDACTED]")-len(literal)) > maxContentBytes {
				return nil, fmt.Errorf("provenance: redaction work limit exceeded")
			}
			text = strings.ReplaceAll(text, literal, "[REDACTED]")
			if len(text) > maxContentBytes {
				return nil, fmt.Errorf("provenance: redaction output limit exceeded")
			}
		}
		output = []byte(text)
	case TransformFilter:
		if len(bodies) != 1 || options.FilterField == "" || len(options.FilterField) > 4096 || len(options.FilterValue) > 4096 {
			return nil, fmt.Errorf("provenance: filtering requires one JSON array and a bounded string equality predicate")
		}
		var records []map[string]json.RawMessage
		if err := json.Unmarshal(bodies[0], &records); err != nil || records == nil {
			return nil, fmt.Errorf("provenance: filtering requires a JSON object array")
		}
		filtered := make([]map[string]json.RawMessage, 0)
		for _, record := range records {
			var value string
			if json.Unmarshal(record[options.FilterField], &value) == nil && value == options.FilterValue {
				filtered = append(filtered, record)
			}
		}
		output, err = json.Marshal(filtered)
	case TransformMetadata:
		metadata := make([]map[string]interface{}, 0, len(bodies))
		for _, body := range bodies {
			metadata = append(metadata, map[string]interface{}{"bytes": len(body), "content_hash": hashContent(body)})
		}
		output, err = json.Marshal(metadata)
	case TransformSummarize:
		// This is a deterministic excerpt, not a claim of semantic LLM
		// summarization. It preserves the original sensitivity without exception.
		if len(bodies) != 1 || options.MaxBytes <= 0 || options.MaxBytes > 4096 || !utf8.Valid(bodies[0]) {
			return nil, fmt.Errorf("provenance: deterministic excerpt requires one UTF-8 input and max_bytes in 1..4096")
		}
		n := options.MaxBytes
		if n > len(bodies[0]) {
			n = len(bodies[0])
		}
		for n > 0 && !utf8.Valid(bodies[0][:n]) {
			n--
		}
		output = bodies[0][:n]
	default:
		return nil, fmt.Errorf("provenance: unsupported trusted transformation")
	}
	if err != nil || len(output) > maxContentBytes {
		return nil, fmt.Errorf("provenance: transformation output is invalid or oversized")
	}
	return s.Transform(parentHandles, transform, contextID, output, ttl, policyVersion)
}
