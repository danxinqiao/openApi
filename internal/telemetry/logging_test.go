package telemetry

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestAsyncLogWriterWritesQueuedLines(t *testing.T) {
	var buffer bytes.Buffer
	writer := newAsyncLogWriter(&buffer)
	if _, err := writer.Write([]byte("one\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("two\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("three\n")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if got := buffer.String(); got != "one\ntwo\nthree\n" {
		t.Fatalf("wrote %q", got)
	}
}

func TestAsyncLogWriterRejectsWritesAfterClose(t *testing.T) {
	writer := newAsyncLogWriter(io.Discard)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	n, err := writer.Write([]byte("late\n"))
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("err = %v, want ErrClosedPipe", err)
	}
	if n != 0 {
		t.Fatalf("n = %d, want 0", n)
	}
}

func TestAsyncLogWriterCopiesInput(t *testing.T) {
	var buffer bytes.Buffer
	writer := newAsyncLogWriter(&buffer)
	line := []byte("original\n")
	if _, err := writer.Write(line); err != nil {
		t.Fatal(err)
	}
	copy(line, "mutated!\n")
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if got := buffer.String(); got != "original\n" {
		t.Fatalf("wrote %q", got)
	}
	if strings.Contains(buffer.String(), "mutated") {
		t.Fatal("writer retained the caller's buffer")
	}
}
