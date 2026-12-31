package service

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const maxCursorLength = 4096

func (registry *Service) encodeCursor(cursor any, message func([]byte) []byte) (string, error) {
	payload, err := json.Marshal(cursor)
	if err != nil {
		return "", fmt.Errorf("encode cursor: %w", err)
	}
	encoding := base64.RawURLEncoding
	// A next page token must also fit the reader's limit.
	if encoding.EncodedLen(len(payload))+1+encoding.EncodedLen(ed25519.SignatureSize) > maxCursorLength {
		return "", errors.New("encoded cursor exceeds the page token limit")
	}
	signature := registry.signingKey.Sign(message(payload))
	return encoding.EncodeToString(payload) + "." + encoding.EncodeToString(signature), nil
}

func splitCursor(value string) ([]byte, []byte, error) {
	if len(value) > maxCursorLength {
		return nil, nil, requestError("invalid_cursor", "cursor is malformed")
	}
	payloadText, signatureText, found := strings.Cut(value, ".")
	if !found || strings.Contains(signatureText, ".") {
		return nil, nil, requestError("invalid_cursor", "cursor is malformed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadText)
	if err != nil {
		return nil, nil, requestError("invalid_cursor", "cursor is malformed")
	}
	signature, err := base64.RawURLEncoding.DecodeString(signatureText)
	if err != nil {
		return nil, nil, requestError("invalid_cursor", "cursor signature is invalid")
	}
	return payload, signature, nil
}

func validCursorPayload(payload []byte, cursor any) bool {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	return decoder.Decode(cursor) == nil && decoder.InputOffset() == int64(len(payload))
}
