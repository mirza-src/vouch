package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mirza-src/vouch/internal/channel"
	"github.com/mirza-src/vouch/internal/protocol"
)

const defaultBaseURL = "https://api.telegram.org"

// Options configures a Telegram approval channel.
type Options struct {
	BotToken       string
	AllowedChatIDs []int64
	BaseURL        string       // optional override for tests
	HTTPClient     *http.Client // optional override
	PollTimeoutSec int          // long-poll timeout in seconds (default 25)
}

type sentMessage struct {
	chatID    int64
	messageID int64
}

type pendingRequest struct {
	req        protocol.Request
	onDecision channel.DecisionFunc
	messages   []sentMessage
	decided    bool
}

// Channel implements channel.Channel using the Telegram Bot API.
type Channel struct {
	token          string
	baseURL        string
	allowedChats   map[int64]struct{}
	chatIDs        []int64
	client         *http.Client
	pollTimeoutSec int

	mu      sync.Mutex
	pending map[string]*pendingRequest
	offset  int64
}

// New creates a new Telegram Channel.
func New(opts Options) (*Channel, error) {
	if opts.BotToken == "" {
		return nil, fmt.Errorf("telegram bot token is required")
	}
	if len(opts.AllowedChatIDs) == 0 {
		return nil, fmt.Errorf("telegram allowed_chat_ids must not be empty")
	}
	baseURL := strings.TrimRight(opts.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	pollTimeout := opts.PollTimeoutSec
	if pollTimeout <= 0 {
		pollTimeout = 25
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: time.Duration(pollTimeout+10) * time.Second,
		}
	}

	allowed := make(map[int64]struct{}, len(opts.AllowedChatIDs))
	chatIDs := make([]int64, 0, len(opts.AllowedChatIDs))
	for _, id := range opts.AllowedChatIDs {
		if _, exists := allowed[id]; !exists {
			allowed[id] = struct{}{}
			chatIDs = append(chatIDs, id)
		}
	}

	return &Channel{
		token:          opts.BotToken,
		baseURL:        baseURL,
		allowedChats:   allowed,
		chatIDs:        chatIDs,
		client:         httpClient,
		pollTimeoutSec: pollTimeout,
		pending:        make(map[string]*pendingRequest),
	}, nil
}

// Name returns "telegram".
func (c *Channel) Name() string {
	return "telegram"
}

// SendApproval sends an inline-keyboard approval prompt to all allowed chats.
func (c *Channel) SendApproval(ctx context.Context, req protocol.Request, onDecision channel.DecisionFunc) error {
	pr := &pendingRequest{
		req:        req,
		onDecision: onDecision,
	}

	c.mu.Lock()
	c.pending[req.ID] = pr
	c.mu.Unlock()

	// Clean up pending entry when context ends.
	go func() {
		<-ctx.Done()
		c.mu.Lock()
		if cur, ok := c.pending[req.ID]; ok && cur == pr {
			delete(c.pending, req.ID)
		}
		c.mu.Unlock()
	}()

	text := formatRequestText(req)
	markup := map[string]any{
		"inline_keyboard": [][]map[string]string{
			{
				{"text": "Approve", "callback_data": "approve:" + req.ID},
				{"text": "Deny", "callback_data": "deny:" + req.ID},
			},
		},
	}

	var firstErr error
	var sent []sentMessage
	for _, chatID := range c.chatIDs {
		msgID, err := c.sendMessage(ctx, chatID, text, markup)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		sent = append(sent, sentMessage{chatID: chatID, messageID: msgID})
	}

	c.mu.Lock()
	pr.messages = append(pr.messages, sent...)
	c.mu.Unlock()

	if len(sent) == 0 && firstErr != nil {
		return firstErr
	}
	return nil
}

// Run starts the long-polling loop for Telegram callback queries until ctx is cancelled.
func (c *Channel) Run(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := c.PollOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
	}
}

// PollOnce performs a single getUpdates call and processes any callback queries.
func (c *Channel) PollOnce(ctx context.Context) error {
	c.mu.Lock()
	offset := c.offset
	c.mu.Unlock()

	payload := map[string]any{
		"offset":          offset,
		"timeout":         c.pollTimeoutSec,
		"allowed_updates": []string{"callback_query"},
	}

	var resp struct {
		OK     bool     `json:"ok"`
		Result []update `json:"result"`
	}
	if err := c.callAPI(ctx, "getUpdates", payload, &resp); err != nil {
		return err
	}

	var maxID int64
	for _, u := range resp.Result {
		if u.UpdateID >= maxID {
			maxID = u.UpdateID + 1
		}
		if u.CallbackQuery != nil {
			c.handleCallback(ctx, u.CallbackQuery)
		}
	}

	if maxID > 0 {
		c.mu.Lock()
		if maxID > c.offset {
			c.offset = maxID
		}
		c.mu.Unlock()
	}
	return nil
}

type update struct {
	UpdateID      int64          `json:"update_id"`
	CallbackQuery *callbackQuery `json:"callback_query,omitempty"`
}

type callbackQuery struct {
	ID      string   `json:"id"`
	Data    string   `json:"data"`
	Message *message `json:"message,omitempty"`
}

type message struct {
	MessageID int64 `json:"message_id"`
	Chat      chat  `json:"chat"`
}

type chat struct {
	ID int64 `json:"id"`
}

func (c *Channel) handleCallback(ctx context.Context, cb *callbackQuery) {
	if cb.Message == nil {
		return
	}
	if _, ok := c.allowedChats[cb.Message.Chat.ID]; !ok {
		_ = c.answerCallbackQuery(ctx, cb.ID, "Unauthorized chat")
		return
	}

	parts := strings.SplitN(cb.Data, ":", 2)
	if len(parts) != 2 {
		_ = c.answerCallbackQuery(ctx, cb.ID, "Invalid action")
		return
	}
	action, reqID := parts[0], parts[1]

	var decision protocol.Decision
	var statusLabel string
	switch action {
	case "approve":
		decision = protocol.DecisionAllow
		statusLabel = "Approved"
	case "deny":
		decision = protocol.DecisionDeny
		statusLabel = "Denied"
	default:
		_ = c.answerCallbackQuery(ctx, cb.ID, "Unknown action")
		return
	}

	c.mu.Lock()
	pr, ok := c.pending[reqID]
	if !ok || pr.decided {
		c.mu.Unlock()
		_ = c.answerCallbackQuery(ctx, cb.ID, "Request already resolved or expired")
		return
	}
	pr.decided = true
	delete(c.pending, reqID)
	msgs := make([]sentMessage, len(pr.messages))
	copy(msgs, pr.messages)
	req := pr.req
	onDecision := pr.onDecision
	c.mu.Unlock()

	if onDecision != nil {
		onDecision(decision, fmt.Sprintf("%s via Telegram", statusLabel))
	}

	_ = c.answerCallbackQuery(ctx, cb.ID, statusLabel)

	updatedText := fmt.Sprintf("%s\n\nDecision: %s", formatRequestText(req), statusLabel)
	for _, m := range msgs {
		_ = c.editMessageText(ctx, m.chatID, m.messageID, updatedText)
	}
}

func (c *Channel) sendMessage(ctx context.Context, chatID int64, text string, replyMarkup any) (int64, error) {
	payload := map[string]any{
		"chat_id":      chatID,
		"text":         text,
		"reply_markup": replyMarkup,
	}
	var resp struct {
		OK     bool    `json:"ok"`
		Result message `json:"result"`
	}
	if err := c.callAPI(ctx, "sendMessage", payload, &resp); err != nil {
		return 0, err
	}
	return resp.Result.MessageID, nil
}

func (c *Channel) answerCallbackQuery(ctx context.Context, callbackQueryID, text string) error {
	payload := map[string]any{
		"callback_query_id": callbackQueryID,
		"text":              text,
	}
	return c.callAPI(ctx, "answerCallbackQuery", payload, nil)
}

func (c *Channel) editMessageText(ctx context.Context, chatID, messageID int64, text string) error {
	payload := map[string]any{
		"chat_id":    chatID,
		"message_id": messageID,
		"text":       text,
	}
	return c.callAPI(ctx, "editMessageText", payload, nil)
}

func (c *Channel) callAPI(ctx context.Context, method string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", method, err)
	}
	url := fmt.Sprintf("%s/bot%s/%s", c.baseURL, c.token, method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build %s request: %w", method, err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("telegram %s: %w", method, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read %s response: %w", method, err)
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("telegram %s returned HTTP %d: %s", method, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if out != nil {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("decode %s response: %w", method, err)
		}
	}
	return nil
}

func formatRequestText(req protocol.Request) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Vouch Approval Request [%s]\n", req.ID)
	fmt.Fprintf(&b, "Capability: %s\n", req.Capability)
	fmt.Fprintf(&b, "Operation: %s\n", req.Operation)
	if req.Target != "" {
		fmt.Fprintf(&b, "Target: %s\n", req.Target)
	}
	if req.Summary != "" {
		fmt.Fprintf(&b, "Summary: %s\n", req.Summary)
	}
	if req.CallerCmd != "" {
		fmt.Fprintf(&b, "Caller: %s (pid %d)\n", req.CallerCmd, req.CallerPID)
	}
	return strings.TrimRight(b.String(), "\n")
}
