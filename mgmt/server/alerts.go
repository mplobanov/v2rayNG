package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// AlertsConfig sends selected device events to the administrator in Telegram. The event a
// person raises on a phone ("something is not working", type user_report) is the one that
// needs a human: the app tells that person the administrator was told, so it must actually
// reach someone. Off when bot token or chat id is empty.
type AlertsConfig struct {
	TelegramBotToken string `json:"telegram_bot_token"`
	TelegramChatID   string `json:"telegram_chat_id"`
	// Event types that alert; default ["user_report"].
	Events []string `json:"events"`
	// Per device and event type, at most one alert in this many seconds (default 120): a
	// person pressing the button again and again is one problem, not five.
	MinIntervalSec int `json:"min_interval_sec"`
	// Telegram Bot API base URL; tests point it at a local server.
	APIURL string `json:"api_url"`
	// The progress of invites (link opened, app downloaded, installed, VPN on) is reported
	// too; true turns that off.
	InvitesOff bool `json:"invites_off"`
}

func (c *AlertsConfig) enabled() bool {
	return c.TelegramBotToken != "" && c.TelegramChatID != ""
}

// alertRetryDelay is the wait before the n-th retry (n × this); tests shorten it.
var alertRetryDelay = 5 * time.Second

type alertEvent struct {
	Device *Device
	Type   string
	Ts     float64
	Data   json.RawMessage
	Net    string
	State  map[string]any
}

type alerter struct {
	cfg    AlertsConfig
	events map[string]bool
	client *http.Client
	loc    *time.Location

	mu   sync.Mutex
	last map[string]time.Time // device|type -> last alert sent
	seen map[string]time.Time // device|type|ts -> when first seen (an event a device sends again)
	// Suppressed by the interval, reported with the next alert.
	held map[string]int
	wg   sync.WaitGroup
	// tellOnce keys -> when told; and the messages of tell that wait for Telegram.
	told  map[string]time.Time
	slots chan struct{}
}

func newAlerter(cfg AlertsConfig, loc *time.Location) *alerter {
	if len(cfg.Events) == 0 {
		cfg.Events = []string{"user_report"}
	}
	if cfg.MinIntervalSec <= 0 {
		cfg.MinIntervalSec = 120
	}
	if cfg.APIURL == "" {
		cfg.APIURL = "https://api.telegram.org"
	}
	a := &alerter{
		cfg:    cfg,
		events: map[string]bool{},
		client: &http.Client{Timeout: 15 * time.Second},
		loc:    loc,
		last:   map[string]time.Time{},
		seen:   map[string]time.Time{},
		held:   map[string]int{},
		told:   map[string]time.Time{},
		slots:  make(chan struct{}, 32),
	}
	for _, e := range cfg.Events {
		a.events[e] = true
	}
	return a
}

func (a *alerter) wants(eventType string) bool {
	return a != nil && a.cfg.enabled() && a.events[eventType]
}

// handle queues the alert for an event that was just stored. It never blocks the caller:
// the device's sync must not wait for Telegram.
func (a *alerter) handle(e alertEvent) {
	if !a.wants(e.Type) {
		return
	}
	key := e.Device.ID + "|" + e.Type
	now := time.Now()
	a.mu.Lock()
	for k, t := range a.seen {
		if now.Sub(t) > 24*time.Hour {
			delete(a.seen, k)
		}
	}
	id := fmt.Sprintf("%s|%.3f", key, e.Ts)
	if _, dup := a.seen[id]; dup {
		a.mu.Unlock()
		return
	}
	a.seen[id] = now
	if last, ok := a.last[key]; ok && now.Sub(last) < time.Duration(a.cfg.MinIntervalSec)*time.Second {
		a.held[key]++
		a.mu.Unlock()
		log.Printf("alert: %s from %s held back (another one %s ago)", e.Type, deviceLabel(e.Device), now.Sub(last).Round(time.Second))
		return
	}
	a.last[key] = now
	held := a.held[key]
	delete(a.held, key)
	a.mu.Unlock()

	text := a.format(e, held)
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		if err := a.send(context.Background(), text); err != nil {
			log.Printf("alert: %s from %s not delivered: %v", e.Type, deviceLabel(e.Device), err)
			return
		}
		log.Printf("alert: %s from %s delivered", e.Type, deviceLabel(e.Device))
	}()
}

// tell sends a message that is not a device event (the progress of an invite), without
// blocking the caller.
func (a *alerter) tell(text string) {
	if a == nil || !a.cfg.enabled() {
		return
	}
	// Some of these are caused by requests anyone can repeat: never more than a handful in
	// flight, so that a burst cannot crowd out the alerts that matter.
	select {
	case a.slots <- struct{}{}:
	default:
		log.Printf("alert: %q dropped: too many messages waiting", strings.SplitN(text, "\n", 2)[0])
		return
	}
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		defer func() { <-a.slots }()
		if err := a.send(context.Background(), text); err != nil {
			log.Printf("alert: %q not delivered: %v", strings.SplitN(text, "\n", 2)[0], err)
		}
	}()
}

// tellOnce is tell for news that the same request can produce again and again (an old link
// opened, a refused code presented at every sync): one message per key a day.
func (a *alerter) tellOnce(key, text string) {
	if a == nil || !a.cfg.enabled() {
		return
	}
	now := time.Now()
	a.mu.Lock()
	for k, t := range a.told {
		if now.Sub(t) > 24*time.Hour {
			delete(a.told, k)
		}
	}
	_, dup := a.told[key]
	if !dup && len(a.told) >= 1000 {
		dup = true // a flood of distinct keys: stay quiet rather than grow
	}
	if !dup {
		a.told[key] = now
	}
	a.mu.Unlock()
	if !dup {
		a.tell(text)
	}
}

// wait is for tests and shutdown: returns once every queued alert was sent or gave up.
func (a *alerter) wait() { a.wg.Wait() }

func deviceLabel(d *Device) string {
	if d.Name != "" {
		return d.Name
	}
	if len(d.ID) > 8 {
		return d.ID[:8]
	}
	return d.ID
}

// format writes a plain-text message (no parse mode: device names and summaries are not
// escaped for Markdown or HTML).
func (a *alerter) format(e alertEvent, held int) string {
	info, _ := parseObject(e.Device.Info)
	data := map[string]any{}
	_ = json.Unmarshal(e.Data, &data)
	when := time.Unix(int64(e.Ts), 0).In(a.loc).Format("15:04 02.01")

	var b strings.Builder
	title := "Device event " + e.Type
	if e.Type == "user_report" {
		title = "«Что-то не работает»"
	}
	fmt.Fprintf(&b, "🆘 %s: %s\n", deviceLabel(e.Device), title)
	var line []string
	line = append(line, when+" MSK")
	if v := strings.TrimSpace(fmt.Sprint(nonNil(dig(info, "model")))); v != "" {
		line = append(line, v)
	}
	if v := strings.TrimSpace(fmt.Sprint(nonNil(dig(info, "android_release")))); v != "" {
		line = append(line, v)
	}
	if v := strings.TrimSpace(fmt.Sprint(nonNil(dig(info, "app_version")))); v != "" {
		line = append(line, "app "+v)
	}
	b.WriteString(strings.Join(line, " · ") + "\n")
	var state []string
	if e.Net != "" {
		state = append(state, "network "+e.Net)
	}
	if run, ok := dig(e.State, "vpn", "running").(bool); ok {
		if run {
			state = append(state, "VPN on")
		} else {
			state = append(state, "VPN off")
		}
	}
	if v, ok := dig(e.State, "vpn", "selected", "remarks").(string); ok && v != "" {
		state = append(state, "server "+v)
	}
	if len(state) > 0 {
		b.WriteString(strings.Join(state, " · ") + "\n")
	}
	if v, ok := data["summary"].(string); ok && v != "" {
		fmt.Fprintf(&b, "Self-check on the phone: %s\n", v)
	}
	if held > 0 {
		fmt.Fprintf(&b, "(+%d more presses since the last alert)\n", held)
	}
	fmt.Fprintf(&b, "ngctl timeline %s --since 30m", deviceLabel(e.Device))
	return b.String()
}

func nonNil(v any) any {
	if v == nil {
		return ""
	}
	return v
}

// send posts one message, with two retries for network errors and Telegram 5xx/429.
func (a *alerter) send(ctx context.Context, text string) error {
	body, _ := json.Marshal(map[string]any{
		"chat_id":                  a.cfg.TelegramChatID,
		"text":                     text,
		"disable_web_page_preview": true,
	})
	url := strings.TrimRight(a.cfg.APIURL, "/") + "/bot" + a.cfg.TelegramBotToken + "/sendMessage"
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * alertRetryDelay):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := a.client.Do(req)
		if err != nil {
			// The error text contains the URL and with it the bot token.
			lastErr = fmt.Errorf("request failed: %s", strings.ReplaceAll(err.Error(), a.cfg.TelegramBotToken, "<token>"))
			continue
		}
		answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		lastErr = fmt.Errorf("telegram %d: %s", resp.StatusCode, strings.TrimSpace(string(answer)))
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
			return lastErr
		}
	}
	return lastErr
}
