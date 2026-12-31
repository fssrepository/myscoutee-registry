package announcementfile

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestAnnouncementFileRejectsInvalidInput(t *testing.T) {
	if _, err := Decode(iotest.ErrReader(io.ErrUnexpectedEOF)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, input, reason string }{
		{"too large", strings.Repeat(" ", int(MaxBytes)-1) + "{}", "exceeds"},
		{"encoding", "{\xff}", "UTF-8"},
		{"unknown", `{"invalid":1}`, "unknown field"},
		{"nested duplicate", `{"items":[{"x":1,"\u0078":2}]}`, "duplicate JSON key"},
		{"missing value", `{"x":}`, "validate"},
		{"unfinished key", `{"x`, "validate"},
		{"unfinished object", `{"x":1`, "validate"},
		{"unfinished array", `[1`, "validate"},
		{"two values", `{} []`, "multiple JSON values"},
		{"trailing junk", `{} !`, "validate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Decode(strings.NewReader(tc.input)); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("want %q, got %v", tc.reason, err)
			}
		})
	}
	if _, err := Decode(strings.NewReader("{}" + strings.Repeat(" ", int(MaxBytes)-2))); err != nil {
		t.Fatal(err)
	}
}

func TestAnnouncementFileMalformedContainers(t *testing.T) {
	for _, input := range []string{"", `{"x":[1,]}`, `{"x":[]]`, `{"a":1,}`, `[1}`, `{"x":`, `{"y":0 "x":1}`, `{"a":1} garbage`} {
		if _, err := Decode(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), "validate") {
			t.Errorf("accepted %q: %v", input, err)
		}
	}
}
