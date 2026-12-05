package protocol

import (
	"encoding/json"
	"io"
	"strings"
	"time"
)

// CollapseStream consumes one complete upstream SSE stream and synthesizes
// the equivalent single (non-streaming) response document in the same
// protocol.
//
// It exists for upstream lanes that only serve streaming responses: the
// gateway forces stream:true on the wire and collapses the events back so
// downstream clients that asked for a plain JSON reply keep working. model is
// the response's model name unless the stream's start event names one. A
// stream that reports an error, cannot be parsed or ends without a terminal
// event is an error.
func CollapseStream(reader io.Reader, protocol Protocol, model string) ([]byte, error) {
	parser := &bridgeStreamParser{
		protocol:          protocol,
		tools:             map[string]bool{},
		toolIDs:           map[string]string{},
		toolNames:         map[string]string{},
		responseArgs:      map[string]bool{},
		responseReasoning: map[string]bool{},
	}
	acc := &collapseAccumulator{
		tools:    map[string]int{},
		toolArgs: map[int]*strings.Builder{},
	}
	acc.response.Created = time.Now().Unix()
	acc.response.Model = model
	terminated := false
	streamErr := error(nil)
	readErr := readSSE(reader, func(eventName, data string) error {
		events, err := parser.Parse(eventName, data)
		if err != nil {
			streamErr = err
			return errStreamUpstreamFailure
		}
		for _, event := range events {
			switch event.Kind {
			case "done":
				terminated = true
				return errStreamNormalTermination
			case "error":
				streamErr = &StreamFailure{Message: event.Error, Type: event.ErrorType}
				return errStreamUpstreamFailure
			default:
				acc.apply(event)
			}
		}
		return nil
	})
	if readErr != nil && readErr != errStreamNormalTermination {
		if streamErr != nil {
			return nil, streamErr
		}
		return nil, readErr
	}
	if !terminated {
		if streamErr != nil {
			return nil, streamErr
		}
		return nil, errSSEUnexpectedEOF
	}
	acc.flush()
	return json.Marshal(encodeBridgeResponse(protocol, acc.response))
}

// collapseAccumulator folds bridge stream events into one bridgeResponse.
// tools maps a stream tool key to its index in response.Tools, and reason
// points at the reasoning block currently accepting deltas, if any.
//
// Text, reasoning, signatures and tool arguments are accumulated in
// strings.Builder values and written into the response once at flush. Adding
// each delta to a string with += would copy the whole field per token and make
// a long generation quadratic in its output length.
type collapseAccumulator struct {
	response bridgeResponse
	tools    map[string]int
	reason   *bridgeBlock

	text      strings.Builder
	reasoning strings.Builder
	signature strings.Builder
	encrypted strings.Builder
	toolArgs  map[int]*strings.Builder
}

// apply folds one stream event into the response. Reasoning text and
// signatures accumulate into the open reasoning block, while encrypted
// reasoning is stored in a block of its own that is closed at once.
func (acc *collapseAccumulator) apply(event bridgeStreamEvent) {
	switch event.Kind {
	case "start":
		if event.ResponseID != "" {
			acc.response.ID = event.ResponseID
		}
		if event.Model != "" {
			acc.response.Model = event.Model
		}
	case "text":
		acc.text.WriteString(event.Text)
	case "reasoning":
		if event.Text == "" && event.Encrypted == "" && event.Signature == "" {
			break
		}
		acc.reasoningBlock()
		acc.reasoning.WriteString(event.Text)
		if event.Encrypted != "" {
			acc.splitReasoning()
			acc.reasoningBlock()
			acc.encrypted.WriteString(event.Encrypted)
			acc.splitReasoning()
		}
	case "reasoning_signature":
		acc.reasoningBlock()
		acc.signature.WriteString(event.Signature)
	case "tool_start":
		acc.toolIndex(event.ToolKey, event.ToolID, event.ToolName)
	case "tool_delta":
		index := acc.toolIndex(event.ToolKey, event.ToolID, event.ToolName)
		builder := acc.toolArgs[index]
		if builder == nil {
			builder = &strings.Builder{}
			acc.toolArgs[index] = builder
		}
		builder.WriteString(event.Text)
	case "usage":
		if event.Usage != nil {
			mergeBridgeUsage(&acc.response.Usage, *event.Usage)
		}
	case "finish":
		acc.response.Stop = event.Stop
	}
}

// flush writes the accumulated builders into the response. It must be called
// once after the stream has been folded.
func (acc *collapseAccumulator) flush() {
	acc.response.Text += acc.text.String()
	acc.flushReasoning()
	for index, builder := range acc.toolArgs {
		if builder.Len() > 0 {
			acc.response.Tools[index].ArgumentsJSON += builder.String()
		}
	}
}

// reasoningBlock returns the open reasoning block that deltas accumulate into,
// appending a new one when none is open: before the first reasoning event, and
// after an encrypted event or splitReasoning has closed the previous block.
func (acc *collapseAccumulator) reasoningBlock() *bridgeBlock {
	if acc.reason == nil {
		acc.response.Reasoning = append(acc.response.Reasoning, bridgeBlock{Kind: "reasoning"})
		acc.reason = &acc.response.Reasoning[len(acc.response.Reasoning)-1]
	}
	return acc.reason
}

// splitReasoning flushes the open block's builders and closes it, so the next
// reasoning delta starts a new one.
func (acc *collapseAccumulator) splitReasoning() {
	acc.flushReasoning()
	acc.reason = nil
}

// flushReasoning writes the reasoning builders into the open block. A block is
// flushed at most once, so the += is not on the per-delta path.
func (acc *collapseAccumulator) flushReasoning() {
	if acc.reason != nil {
		if acc.reasoning.Len() > 0 {
			acc.reason.Text += acc.reasoning.String()
		}
		if acc.signature.Len() > 0 {
			acc.reason.Signature += acc.signature.String()
		}
		if acc.encrypted.Len() > 0 {
			acc.reason.Encrypted += acc.encrypted.String()
		}
	}
	acc.reasoning.Reset()
	acc.signature.Reset()
	acc.encrypted.Reset()
}

// toolIndex returns the index of the tool call for a stream tool key,
// appending it on first sight and filling in an ID or name that earlier events
// lacked.
func (acc *collapseAccumulator) toolIndex(key, id, name string) int {
	if index, ok := acc.tools[key]; ok {
		block := &acc.response.Tools[index]
		if block.ID == "" {
			block.ID = id
		}
		if block.Name == "" {
			block.Name = name
		}
		return index
	}
	acc.response.Tools = append(acc.response.Tools, bridgeBlock{Kind: "tool_call", ID: id, Name: name})
	index := len(acc.response.Tools) - 1
	acc.tools[key] = index
	return index
}
