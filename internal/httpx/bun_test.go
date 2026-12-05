package httpx

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type trackingBody struct {
	reader io.Reader
	closed bool
}

func (b *trackingBody) Read(p []byte) (int, error) { return b.reader.Read(p) }
func (b *trackingBody) Close() error               { b.closed = true; return nil }

func TestPrepareRequestBodyStreamsKnownLength(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "https://example.com/v1", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := prepareRequestBody(req)
	if err != nil {
		t.Fatal(err)
	}
	defer body.close()
	if !body.has || body.length != 5 {
		t.Fatalf("has=%v length=%d, want true/5", body.has, body.length)
	}
	if body.first == nil || body.get == nil {
		t.Fatal("known-length body should stream from req.Body and remain replayable")
	}
	reader, err := body.reader()
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if string(data) != "hello" {
		t.Fatalf("first read = %q, want hello", data)
	}
	replay, err := body.reader()
	if err != nil {
		t.Fatal(err)
	}
	data, err = io.ReadAll(replay)
	if err != nil {
		t.Fatal(err)
	}
	_ = replay.Close()
	if string(data) != "hello" {
		t.Fatalf("replay = %q, want hello", data)
	}
}

func TestPrepareRequestBodyBuffersUnknownLength(t *testing.T) {
	tracked := &trackingBody{reader: strings.NewReader("payload")}
	req := &http.Request{
		Method:        http.MethodPost,
		URL:           mustURL(t, "https://example.com/v1"),
		Body:          tracked,
		ContentLength: -1,
	}
	body, err := prepareRequestBody(req)
	if err != nil {
		t.Fatal(err)
	}
	defer body.close()
	if !body.has || body.length != int64(len("payload")) {
		t.Fatalf("has=%v length=%d, want true/%d", body.has, body.length, len("payload"))
	}
	if !tracked.closed {
		t.Fatal("original body was not closed after buffering")
	}
	if body.first != nil {
		t.Fatal("buffered body should not keep req.Body")
	}
	for i := 0; i < 2; i++ {
		reader, err := body.reader()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		_ = reader.Close()
		if string(data) != "payload" {
			t.Fatalf("read %d = %q, want payload", i, data)
		}
	}
}

func TestPrepareRequestBodyWithoutBody(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.com/v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := prepareRequestBody(req)
	if err != nil {
		t.Fatal(err)
	}
	if body.has || body.first != nil {
		t.Fatalf("has=%v first=%v, want no body", body.has, body.first)
	}
	reader, err := body.reader()
	if err != nil || reader != nil {
		t.Fatalf("reader = %v, %v; want nil, nil", reader, err)
	}
}

func TestRequestBodyNotReplayable(t *testing.T) {
	tracked := &trackingBody{reader: strings.NewReader("once")}
	req := &http.Request{
		Method:        http.MethodPost,
		URL:           mustURL(t, "https://example.com/v1"),
		Body:          tracked,
		ContentLength: 4,
	}
	body, err := prepareRequestBody(req)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := body.reader()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(reader)
	_ = reader.Close()
	if _, err := body.reader(); err == nil {
		t.Fatal("second read should fail without GetBody")
	}
}

func TestBunRequestHeadWritesContentLength(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "https://example.com/v1", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	head, _, err := bunRequestHead(req, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(head), "Content-Length: 5\r\n") {
		t.Fatalf("head missing Content-Length: 5:\n%s", head)
	}

	head, _, err = bunRequestHead(req, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(head), "Content-Length") {
		t.Fatalf("bodyless head should omit Content-Length:\n%s", head)
	}
}

func TestBunReplayable(t *testing.T) {
	post, err := http.NewRequest(http.MethodPost, "https://example.com/v1", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := prepareRequestBody(post)
	if err != nil {
		t.Fatal(err)
	}
	if bunReplayable(post, body) {
		t.Fatal("POST without an idempotency key should not replay")
	}
	post.Header.Set("Idempotency-Key", "abc")
	if !bunReplayable(post, body) {
		t.Fatal("POST with an idempotency key should replay")
	}
	post.GetBody = nil
	post.Body = io.NopCloser(strings.NewReader("x"))
	body, err = prepareRequestBody(post)
	if err != nil {
		t.Fatal(err)
	}
	if bunReplayable(post, body) {
		t.Fatal("non-replayable body should not replay")
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
