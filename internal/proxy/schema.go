package proxy

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"unicode/utf8"
)

// ValidateArguments implements the deliberately bounded schema subset accepted
// for registered workers. Unsupported schema keywords fail registration instead
// of silently disabling a constraint. This is not a general JSON Schema engine.
func ValidateArguments(schema, args json.RawMessage) error {
	var definition map[string]interface{}
	if err := json.Unmarshal(schema, &definition); err != nil || definition == nil {
		return fmt.Errorf("proxy: inputSchema must be an object")
	}
	if err := checkSchema(definition, 0); err != nil {
		return err
	}
	var value interface{}
	if err := json.Unmarshal(args, &value); err != nil {
		return fmt.Errorf("proxy: invalid JSON arguments")
	}
	if _, ok := value.(map[string]interface{}); !ok {
		return fmt.Errorf("proxy: arguments must be an object")
	}
	return validateValue(definition, value, 0)
}

func checkSchema(s map[string]interface{}, depth int) error {
	if depth > 16 {
		return fmt.Errorf("proxy: schema nesting exceeds limit")
	}
	for k, v := range s {
		switch k {
		case "type":
			t, ok := v.(string)
			if !ok || (t != "object" && t != "array" && t != "string" && t != "boolean" && t != "integer" && t != "number" && t != "null") {
				return fmt.Errorf("proxy: unsupported schema type")
			}
		case "description", "title":
			if _, ok := v.(string); !ok {
				return fmt.Errorf("proxy: invalid schema annotation")
			}
		case "$schema":
			if v != "https://json-schema.org/draft/2020-12/schema" {
				return fmt.Errorf("proxy: unsupported schema dialect")
			}
		case "required":
			a, ok := v.([]interface{})
			if !ok {
				return fmt.Errorf("proxy: required must be an array")
			}
			for _, e := range a {
				if _, ok := e.(string); !ok {
					return fmt.Errorf("proxy: invalid required property")
				}
			}
		case "enum":
			a, ok := v.([]interface{})
			if !ok || len(a) == 0 {
				return fmt.Errorf("proxy: enum must be nonempty")
			}
		case "additionalProperties":
			if _, ok := v.(bool); !ok {
				return fmt.Errorf("proxy: only boolean additionalProperties supported")
			}
		case "properties":
			props, ok := v.(map[string]interface{})
			if !ok {
				return fmt.Errorf("proxy: properties must be an object")
			}
			for _, raw := range props {
				sub, ok := raw.(map[string]interface{})
				if !ok {
					return fmt.Errorf("proxy: invalid property schema")
				}
				if err := checkSchema(sub, depth+1); err != nil {
					return err
				}
			}
		case "items":
			sub, ok := v.(map[string]interface{})
			if !ok {
				return fmt.Errorf("proxy: invalid items schema")
			}
			if err := checkSchema(sub, depth+1); err != nil {
				return err
			}
		case "minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems":
			if _, ok := v.(float64); !ok {
				return fmt.Errorf("proxy: invalid numeric schema bound")
			}
		default:
			return fmt.Errorf("proxy: unsupported schema keyword %q", k)
		}
	}
	return nil
}

func validateValue(s map[string]interface{}, v interface{}, depth int) error {
	if depth > 16 {
		return fmt.Errorf("proxy: arguments nesting exceeds limit")
	}
	t, _ := s["type"].(string)
	valid := t == ""
	switch t {
	case "object":
		_, valid = v.(map[string]interface{})
	case "array":
		_, valid = v.([]interface{})
	case "string":
		_, valid = v.(string)
	case "boolean":
		_, valid = v.(bool)
	case "number":
		_, valid = v.(float64)
	case "integer":
		f, ok := v.(float64)
		valid = ok && math.Trunc(f) == f
	case "null":
		valid = v == nil
	}
	if !valid {
		return fmt.Errorf("proxy: argument type mismatch (expected %s)", t)
	}
	if enum, ok := s["enum"].([]interface{}); ok {
		found := false
		for _, e := range enum {
			if reflect.DeepEqual(e, v) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("proxy: argument is outside approved enum")
		}
	}
	switch value := v.(type) {
	case map[string]interface{}:
		if required, ok := s["required"].([]interface{}); ok {
			for _, raw := range required {
				if _, exists := value[raw.(string)]; !exists {
					return fmt.Errorf("proxy: required argument missing")
				}
			}
		}
		props, _ := s["properties"].(map[string]interface{})
		for k, field := range value {
			if raw, ok := props[k]; ok {
				if err := validateValue(raw.(map[string]interface{}), field, depth+1); err != nil {
					return err
				}
			} else if additional, ok := s["additionalProperties"].(bool); ok && !additional {
				return fmt.Errorf("proxy: unknown argument property")
			}
		}
	case []interface{}:
		if err := validateBounds(s, float64(len(value)), "minItems", "maxItems"); err != nil {
			return err
		}
		if sub, ok := s["items"].(map[string]interface{}); ok {
			for _, item := range value {
				if err := validateValue(sub, item, depth+1); err != nil {
					return err
				}
			}
		}
	case string:
		return validateBounds(s, float64(utf8.RuneCountInString(value)), "minLength", "maxLength")
	case float64:
		return validateBounds(s, value, "minimum", "maximum")
	}
	return nil
}

func validateBounds(s map[string]interface{}, value float64, min, max string) error {
	if bound, ok := s[min].(float64); ok && value < bound {
		return fmt.Errorf("proxy: argument below approved bound")
	}
	if bound, ok := s[max].(float64); ok && value > bound {
		return fmt.Errorf("proxy: argument exceeds approved bound")
	}
	return nil
}
