// Package strictjson checks the JSON envelope shared by Registry requests
// and announcement files before their typed, unknown-field-rejecting decode.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Validate checks for one complete value with unique keys at every depth.
// Inputs are already size-limited and UTF-8 checked by their respective readers.
func Validate(contents []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.UseNumber()
	if err := value(decoder); err != nil {
		return err
	}
	_, err := decoder.Token()
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return errors.New("multiple JSON values")
	}
	return err
}

func value(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	open, container := token.(json.Delim)
	if !container {
		return nil
	}

	// Decoder.Token enforces matching delimiters and string object keys.
	// More stops before the closing delimiter, which Token must consume.
	var seen map[string]struct{}
	if open == '{' {
		seen = make(map[string]struct{})
	}
	for decoder.More() {
		if open == '{' {
			k, err := decoder.Token()
			if err != nil {
				return err
			}
			key := k.(string)
			if _, duplicate := seen[key]; duplicate {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
		}
		if err := value(decoder); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}
