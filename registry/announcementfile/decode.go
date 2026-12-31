package announcementfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/fssrepository/myscoutee-registry/registry/internal/strictjson"
	"github.com/fssrepository/myscoutee-registry/registry/protocol"
)

const MaxBytes int64 = 256 * 1024

func Decode(reader io.Reader) (protocol.AnnouncementDraft, error) {
	contents, err := io.ReadAll(io.LimitReader(reader, MaxBytes+1))
	if err != nil {
		return protocol.AnnouncementDraft{}, fmt.Errorf(
			"read announcement JSON: %w",
			err,
		)
	}
	if int64(len(contents)) > MaxBytes {
		return protocol.AnnouncementDraft{}, fmt.Errorf(
			"announcement JSON exceeds %d bytes",
			MaxBytes,
		)
	}
	if !utf8.Valid(contents) {
		return protocol.AnnouncementDraft{}, errors.New(
			"announcement JSON is not valid UTF-8",
		)
	}
	if err := strictjson.Validate(contents); err != nil {
		return protocol.AnnouncementDraft{}, fmt.Errorf(
			"validate announcement JSON: %w",
			err,
		)
	}
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var draft protocol.AnnouncementDraft
	if err := decoder.Decode(&draft); err != nil {
		return protocol.AnnouncementDraft{}, fmt.Errorf(
			"decode announcement JSON: %w",
			err,
		)
	}
	return draft, nil
}
