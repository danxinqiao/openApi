package protocol

import (
	"errors"
	"strings"
	"testing"
)

func TestReadSSEParsesFrames(t *testing.T) {
	stream := ": keepalive\nevent: message\ndata: {\"a\":1}\ndata: line2\n\ndata: {\"b\":2}\r\n\r\n"
	var got [][2]string
	err := readSSE(strings.NewReader(stream), func(eventName, data string) error {
		got = append(got, [2]string{eventName, data})
		return nil
	})
	if err != nil {
		t.Fatalf("readSSE: %v", err)
	}
	want := [][2]string{
		{"message", "{\"a\":1}\nline2"},
		{"", "{\"b\":2}"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("record %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestReadSSELongLine(t *testing.T) {
	payload := strings.Repeat("x", 100<<10)
	var got string
	err := readSSE(strings.NewReader("data: "+payload+"\n\n"), func(_, data string) error {
		got = data
		return nil
	})
	if err != nil {
		t.Fatalf("readSSE: %v", err)
	}
	if got != payload {
		t.Fatalf("long line was not reassembled: got %d bytes", len(got))
	}
}

func TestReadSSEUnterminatedFinalRecord(t *testing.T) {
	for _, stream := range []string{"data: x\n", "data: x"} {
		err := readSSE(strings.NewReader(stream), func(string, string) error { return nil })
		if err != errSSEUnexpectedEOF {
			t.Fatalf("readSSE(%q) = %v, want errSSEUnexpectedEOF", stream, err)
		}
	}
}

type failReader struct {
	data []byte
	err  error
}

func (r *failReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestReadSSEDoesNotFlushOnReadError(t *testing.T) {
	readErr := errors.New("boom")
	calls := 0
	err := readSSE(&failReader{data: []byte("data: x"), err: readErr}, func(string, string) error {
		calls++
		return nil
	})
	if err != readErr {
		t.Fatalf("readSSE error = %v, want %v", err, readErr)
	}
	if calls != 0 {
		t.Fatalf("delivered %d unterminated records on a read error", calls)
	}
}

func TestParseSSEFrameMatchesReadSSE(t *testing.T) {
	frame := []byte("event: message\r\ndata: {\"a\":1}\r\ndata: line2\r\n\r\n")
	var fromFrame, fromReader [][2]string
	if err := parseSSEFrame(frame, func(eventName, data string) error {
		fromFrame = append(fromFrame, [2]string{eventName, data})
		return nil
	}); err != nil {
		t.Fatalf("parseSSEFrame: %v", err)
	}
	if err := readSSE(strings.NewReader(string(frame)), func(eventName, data string) error {
		fromReader = append(fromReader, [2]string{eventName, data})
		return nil
	}); err != nil {
		t.Fatalf("readSSE: %v", err)
	}
	if len(fromFrame) != 1 || len(fromReader) != 1 || fromFrame[0] != fromReader[0] {
		t.Fatalf("parseSSEFrame %+v differs from readSSE %+v", fromFrame, fromReader)
	}
}

func TestNextSSEBoundaryFrom(t *testing.T) {
	data := []byte("data: a\n\ndata: b\n\n")
	if index, width := nextSSEBoundary(data, 0); index != 7 || width != 2 {
		t.Fatalf("first boundary = (%d,%d), want (7,2)", index, width)
	}
	if index, width := nextSSEBoundary(data, 9); index != 16 || width != 2 {
		t.Fatalf("second boundary = (%d,%d), want (16,2)", index, width)
	}
	if index, _ := nextSSEBoundary([]byte("data: a"), 0); index != -1 {
		t.Fatalf("incomplete frame boundary = %d, want -1", index)
	}
	crlf := []byte("data: a\r\n\r\n")
	if index, width := nextSSEBoundary(crlf, 0); index != 7 || width != 4 {
		t.Fatalf("CRLF boundary = (%d,%d), want (7,4)", index, width)
	}
}

func TestStreamUsageTrackerForwardsLargeFrameAcrossChunks(t *testing.T) {
	observer := streamUsageObserver(Chat)
	var forwarded []byte
	observer.forward = func(frame []byte) error {
		forwarded = append(forwarded, frame...)
		return nil
	}
	content := strings.Repeat("a", 128<<10)
	frame := []byte("data: {\"id\":\"x\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"" + content + "\"}}]}\n\n")
	want := string(frame)
	for offset := 0; offset < len(frame); {
		n := min(4096, len(frame)-offset)
		if _, err := observer.Write(frame[offset : offset+n]); err != nil {
			t.Fatalf("Write at %d: %v", offset, err)
		}
		offset += n
	}
	observer.Finish()
	if err := observer.ParseError(); err != nil {
		t.Fatalf("ParseError: %v", err)
	}
	if string(forwarded) != want {
		t.Fatalf("forwarded %d bytes, want %d", len(forwarded), len(want))
	}
}

func TestStreamUsageTrackerBoundaryAcrossChunks(t *testing.T) {
	observer := streamUsageObserver(Chat)
	frames := 0
	observer.forward = func([]byte) error {
		frames++
		return nil
	}
	if _, err := observer.Write([]byte("data: {\"id\":\"x\"}\n")); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	if frames != 0 {
		t.Fatalf("forwarded %d frames before the terminator", frames)
	}
	if _, err := observer.Write([]byte("\n")); err != nil {
		t.Fatalf("second Write: %v", err)
	}
	if frames != 1 {
		t.Fatalf("forwarded %d frames, want 1", frames)
	}
}

func TestCollapseAccumulatorBuilders(t *testing.T) {
	acc := &collapseAccumulator{tools: map[string]int{}, toolArgs: map[int]*strings.Builder{}}
	acc.apply(bridgeStreamEvent{Kind: "text", Text: "hel"})
	acc.apply(bridgeStreamEvent{Kind: "text", Text: "lo"})
	acc.apply(bridgeStreamEvent{Kind: "reasoning", Text: "thin"})
	acc.apply(bridgeStreamEvent{Kind: "reasoning", Text: "k"})
	acc.apply(bridgeStreamEvent{Kind: "reasoning_signature", Signature: "sig"})
	acc.apply(bridgeStreamEvent{Kind: "tool_start", ToolKey: "0", ToolID: "call", ToolName: "fn"})
	acc.apply(bridgeStreamEvent{Kind: "tool_delta", ToolKey: "0", Text: `{"a":`})
	acc.apply(bridgeStreamEvent{Kind: "tool_delta", ToolKey: "0", Text: `1}`})
	acc.flush()

	if acc.response.Text != "hello" {
		t.Fatalf("text = %q, want hello", acc.response.Text)
	}
	if len(acc.response.Reasoning) != 1 {
		t.Fatalf("reasoning blocks = %d, want 1", len(acc.response.Reasoning))
	}
	if block := acc.response.Reasoning[0]; block.Text != "think" || block.Signature != "sig" {
		t.Fatalf("reasoning block = %+v", block)
	}
	if len(acc.response.Tools) != 1 || acc.response.Tools[0].ArgumentsJSON != `{"a":1}` {
		t.Fatalf("tools = %+v", acc.response.Tools)
	}
}

func TestCollapseAccumulatorEncryptedReasoningSplit(t *testing.T) {
	acc := &collapseAccumulator{tools: map[string]int{}, toolArgs: map[int]*strings.Builder{}}
	acc.apply(bridgeStreamEvent{Kind: "reasoning", Text: "a", Encrypted: "enc"})
	acc.apply(bridgeStreamEvent{Kind: "reasoning", Text: "b"})
	acc.flush()

	want := []bridgeBlock{
		{Kind: "reasoning", Text: "a"},
		{Kind: "reasoning", Encrypted: "enc"},
		{Kind: "reasoning", Text: "b"},
	}
	if len(acc.response.Reasoning) != len(want) {
		t.Fatalf("reasoning blocks = %d, want %d: %+v", len(acc.response.Reasoning), len(want), acc.response.Reasoning)
	}
	for i := range want {
		if acc.response.Reasoning[i] != want[i] {
			t.Fatalf("block %d = %+v, want %+v", i, acc.response.Reasoning[i], want[i])
		}
	}
}

func TestCollapseStreamFlushesAccumulatedText(t *testing.T) {
	stream := "data: {\"id\":\"x\",\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n" +
		"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n" +
		"data: [DONE]\n\n"
	out, err := CollapseStream(strings.NewReader(stream), Chat, "m")
	if err != nil {
		t.Fatalf("CollapseStream: %v", err)
	}
	if !strings.Contains(string(out), `"hi"`) || !strings.Contains(string(out), `"stop"`) {
		t.Fatalf("collapsed response lost text or stop reason: %s", out)
	}
}
