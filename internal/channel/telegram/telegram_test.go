package telegram

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/mirza-src/vouch/internal/protocol"
)

func TestTelegramApprovalFlow(t *testing.T) {
	var (
		mu             sync.Mutex
		sentMessages   []map[string]any
		answered       []map[string]any
		editedMessages []map[string]any
		updatesQueue   []update
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)

		mu.Lock()
		defer mu.Unlock()

		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			sentMessages = append(sentMessages, body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": map[string]any{"message_id": 42, "chat": map[string]any{"id": body["chat_id"]}},
			})
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			res := updatesQueue
			updatesQueue = nil
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": res,
			})
		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"):
			answered = append(answered, body)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		case strings.HasSuffix(r.URL.Path, "/editMessageText"):
			editedMessages = append(editedMessages, body)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ch, err := New(Options{
		BotToken:       "test-token",
		AllowedChatIDs: []int64{1001},
		BaseURL:        srv.URL,
		PollTimeoutSec: 1,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var gotDecision protocol.Decision
	var gotReason string
	var decidedCount int

	req := protocol.Request{
		ID:         "req-1",
		Capability: "sudo",
		Operation:  "exec",
		Target:     "nh os switch",
		Summary:    "Switch NixOS configuration",
	}
	if err := ch.SendApproval(ctx, req, func(d protocol.Decision, reason string) {
		decidedCount++
		gotDecision = d
		gotReason = reason
	}); err != nil {
		t.Fatalf("SendApproval: %v", err)
	}

	mu.Lock()
	if len(sentMessages) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 sent message, got %d", len(sentMessages))
	}
	// First queue an unauthorized chat callback: must be ignored.
	updatesQueue = []update{
		{
			UpdateID: 10,
			CallbackQuery: &callbackQuery{
				ID:      "cb-unauth",
				Data:    "approve:req-1",
				Message: &message{MessageID: 42, Chat: chat{ID: 9999}},
			},
		},
	}
	mu.Unlock()

	if err := ch.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce unauth: %v", err)
	}
	if decidedCount != 0 {
		t.Fatalf("unauthorized chat should not decide request")
	}

	// Now queue an authorized approve callback.
	mu.Lock()
	updatesQueue = []update{
		{
			UpdateID: 11,
			CallbackQuery: &callbackQuery{
				ID:      "cb-auth",
				Data:    "approve:req-1",
				Message: &message{MessageID: 42, Chat: chat{ID: 1001}},
			},
		},
	}
	mu.Unlock()

	if err := ch.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce auth: %v", err)
	}
	if decidedCount != 1 || gotDecision != protocol.DecisionAllow {
		t.Fatalf("expected 1 allow decision, got count=%d decision=%q reason=%q", decidedCount, gotDecision, gotReason)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(answered) != 2 {
		t.Fatalf("expected 2 answerCallbackQuery calls, got %d", len(answered))
	}
	if len(editedMessages) != 1 {
		t.Fatalf("expected 1 editMessageText call, got %d", len(editedMessages))
	}
	if text, _ := editedMessages[0]["text"].(string); !strings.Contains(text, "Decision: Approved") {
		t.Fatalf("expected edited text to contain Approved, got %q", text)
	}
}
