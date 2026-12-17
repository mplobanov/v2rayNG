package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTelegram records sendMessage calls; status is what it answers.
type fakeTelegram struct {
	mu     sync.Mutex
	paths  []string
	bodies []map[string]any
	status int
}

func (f *fakeTelegram) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path)
	f.bodies = append(f.bodies, m)
	status := f.status
	f.mu.Unlock()
	if status == 0 {
		status = 200
	}
	w.WriteHeader(status)
	w.Write([]byte(`{"ok":true}`))
}

func (f *fakeTelegram) texts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, b := range f.bodies {
		out = append(out, b["text"].(string))
	}
	return out
}

func syncEvents(t *testing.T, url, token string, events ...eventIn) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"state":  map[string]any{"vpn": map[string]any{"running": true, "selected": map[string]any{"remarks": "Test server"}}},
		"events": events,
	})
	req, _ := http.NewRequest("POST", url+"/v1/sync", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("sync: %d", resp.StatusCode)
	}
}

func alertTestServer(t *testing.T, tg *fakeTelegram, interval int) (*Server, string) {
	t.Helper()
	tgs := httptest.NewServer(tg)
	t.Cleanup(tgs.Close)
	st := openTestStore(t)
	cfg := &Config{Alerts: AlertsConfig{TelegramBotToken: "123:secret", TelegramChatID: "42", APIURL: tgs.URL, MinIntervalSec: interval}}
	srv := NewServer(cfg, st)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	info := `{"model":"iPhone","android_release":"iOS 27.2.1","app_version":"26.11.6 (26112613)"}`
	if _, err := st.Exec(`INSERT INTO devices(id, token_hash, name, status, enrolled_at, info) VALUES('dev-1',?, 'phone-1','approved',?,?)`,
		sha256Hex("tok-1"), time.Now().Unix(), info); err != nil {
		t.Fatal(err)
	}
	return srv, ts.URL
}

func TestUserReportAlertsTheAdministrator(t *testing.T) {
	tg := &fakeTelegram{}
	srv, url := alertTestServer(t, tg, 120)
	now := float64(time.Now().Unix())

	syncEvents(t, url, "tok-1",
		eventIn{Ts: now, Type: "vpn_start", Data: json.RawMessage(`{}`)},
		eventIn{Ts: now + 1, Type: "user_report", Data: json.RawMessage(`{"summary":"3/3 ok"}`)},
	)
	srv.alerts.wait()

	texts := tg.texts()
	if len(texts) != 1 {
		t.Fatalf("want 1 alert, got %d: %q", len(texts), texts)
	}
	for _, want := range []string{"phone-1", "Что-то не работает", "iOS 27.2.1", "26112613", "VPN on", "Test server", "3/3 ok", "ngctl timeline phone-1"} {
		if !strings.Contains(texts[0], want) {
			t.Errorf("alert lacks %q:\n%s", want, texts[0])
		}
	}
	if tg.paths[0] != "/bot123:secret/sendMessage" || tg.bodies[0]["chat_id"] != "42" {
		t.Errorf("sent to %s chat %v", tg.paths[0], tg.bodies[0]["chat_id"])
	}

	// The same event sent again (lost sync response) is not a new report.
	syncEvents(t, url, "tok-1", eventIn{Ts: now + 1, Type: "user_report", Data: json.RawMessage(`{"summary":"3/3 ok"}`)})
	// A second press within the interval is held back and counted into the next alert.
	syncEvents(t, url, "tok-1", eventIn{Ts: now + 5, Type: "user_report", Data: json.RawMessage(`{"summary":"0/3 ok"}`)})
	srv.alerts.wait()
	if n := len(tg.texts()); n != 1 {
		t.Fatalf("duplicate or held report was sent: %d alerts", n)
	}
	srv.alerts.mu.Lock()
	srv.alerts.last["dev-1|user_report"] = time.Now().Add(-time.Hour)
	srv.alerts.mu.Unlock()
	syncEvents(t, url, "tok-1", eventIn{Ts: now + 200, Type: "user_report", Data: json.RawMessage(`{"summary":"1/3 ok"}`)})
	srv.alerts.wait()
	texts = tg.texts()
	if len(texts) != 2 || !strings.Contains(texts[1], "+1 more presses") || !strings.Contains(texts[1], "1/3 ok") {
		t.Fatalf("second alert: %q", texts)
	}
}

func TestAlertsOffWithoutTokenAndForOtherEvents(t *testing.T) {
	a := newAlerter(AlertsConfig{}, time.UTC)
	if a.wants("user_report") {
		t.Fatal("alerts on without a token")
	}
	a = newAlerter(AlertsConfig{TelegramBotToken: "x", TelegramChatID: "1"}, time.UTC)
	if !a.wants("user_report") || a.wants("vpn_start") {
		t.Fatal("default event list must be exactly user_report")
	}
}

func TestAlertSendErrorsHideTheToken(t *testing.T) {
	saved := alertRetryDelay
	alertRetryDelay = 10 * time.Millisecond
	t.Cleanup(func() { alertRetryDelay = saved })
	a := newAlerter(AlertsConfig{TelegramBotToken: "123:secret", TelegramChatID: "1", APIURL: "http://127.0.0.1:1"}, time.UTC)
	a.client.Timeout = time.Second
	err := a.send(t.Context(), "x")
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("error %v", err)
	}
	tg := &fakeTelegram{status: 400}
	tgs := httptest.NewServer(tg)
	defer tgs.Close()
	a = newAlerter(AlertsConfig{TelegramBotToken: "123:secret", TelegramChatID: "1", APIURL: tgs.URL}, time.UTC)
	if err := a.send(t.Context(), "x"); err == nil || len(tg.texts()) != 1 {
		t.Fatalf("a 400 must fail at once without retries: %v, %d calls", err, len(tg.texts()))
	}
}
