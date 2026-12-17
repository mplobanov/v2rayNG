package main

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	androidUA = "Mozilla/5.0 (Linux; Android 14; SM-A546B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
	desktopUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
	iphoneUA  = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
	botUA     = "TelegramBot (like TwitterBot)"
)

// fakeAPK builds a file with the layout of a signed APK: a zip whose central directory is
// preceded by an APK Signing Block with a v2 signer pair and a padding pair.
func fakeAPK(t *testing.T, padding int, marker string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"AndroidManifest.xml", "classes.dex"} {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		body := make([]byte, 5000)
		rand.Read(body)
		w.Write(append([]byte(marker), body...))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	z := buf.Bytes()
	eocd := len(z) - apkEOCDMinSize
	cd := int(binary.LittleEndian.Uint32(z[eocd+16:]))
	signer := make([]byte, 700)
	rand.Read(signer)
	pairs := []apkPair{{ID: 0x7109871a, Value: signer}}
	if padding >= 0 {
		pairs = append(pairs, apkPair{ID: apkPaddingID, Value: make([]byte, padding)})
	}
	block := buildAPKSigBlock(pairs)
	out := append([]byte{}, z[:cd]...)
	out = append(out, block...)
	out = append(out, z[cd:]...)
	binary.LittleEndian.PutUint32(out[len(out)-apkEOCDMinSize+16:], uint32(cd+len(block)))
	return out
}

func personalise(t *testing.T, apk []byte, code string) []byte {
	t.Helper()
	l, err := readAPKLayout(bytes.NewReader(apk), int64(len(apk)))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(l.personalised(bytes.NewReader(apk), code))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func inviteIn(t *testing.T, apk []byte) string {
	t.Helper()
	l, err := readAPKLayout(bytes.NewReader(apk), int64(len(apk)))
	if err != nil {
		t.Fatalf("personalised file is not a valid APK layout: %v", err)
	}
	// The zip must still open: the end record has to point at the moved central directory.
	zr, err := zip.NewReader(bytes.NewReader(apk), int64(len(apk)))
	if err != nil {
		t.Fatalf("personalised file is not a zip: %v", err)
	}
	if len(zr.File) != 2 {
		t.Fatalf("zip entries: %d", len(zr.File))
	}
	n := 0
	for _, p := range l.Pairs {
		if p.ID == apkInviteID {
			n++
		}
	}
	if n > 1 {
		t.Fatalf("%d invite pairs", n)
	}
	v, _ := l.invitePair()
	return v
}

func TestPersonalisedAPKKeepsSizeAndSignedBytes(t *testing.T) {
	apk := fakeAPK(t, 2000, "x")
	orig, _ := readAPKLayout(bytes.NewReader(apk), int64(len(apk)))
	a := personalise(t, apk, "aaaaaaaaaaaaaaaaaaaa")
	b := personalise(t, apk, "bbbbbbbbbbbbbbbbbbbb")
	if len(a) != len(apk) || len(b) != len(apk) {
		t.Fatalf("size changed: %d, %d, original %d", len(a), len(b), len(apk))
	}
	if got := inviteIn(t, a); got != "aaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("code A: %q", got)
	}
	if got := inviteIn(t, b); got != "bbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("code B: %q", got)
	}
	// What the signature covers is untouched: the zip entries, the central directory, and
	// the end record (its offset field did not need to move), and the signer pair.
	if !bytes.Equal(a[:orig.SigStart], apk[:orig.SigStart]) || !bytes.Equal(a[orig.CDOffset:], apk[orig.CDOffset:]) {
		t.Fatal("signed sections changed")
	}
	la, _ := readAPKLayout(bytes.NewReader(a), int64(len(a)))
	var signerA, signerO []byte
	for _, p := range la.Pairs {
		if p.ID == 0x7109871a {
			signerA = p.Value
		}
	}
	for _, p := range orig.Pairs {
		if p.ID == 0x7109871a {
			signerO = p.Value
		}
	}
	if !bytes.Equal(signerA, signerO) || len(signerA) == 0 {
		t.Fatal("signer pair changed")
	}
	// A personalised copy can be personalised again: the code is replaced, not added.
	c := personalise(t, a, "cccccccccccccccccccc")
	if got := inviteIn(t, c); got != "cccccccccccccccccccc" || len(c) != len(apk) {
		t.Fatalf("re-personalised: %q, size %d", got, len(c))
	}
}

func TestPersonalisedAPKWithoutRoomInPadding(t *testing.T) {
	for _, padding := range []int{-1, 0, 10} {
		apk := fakeAPK(t, padding, "x")
		orig, _ := readAPKLayout(bytes.NewReader(apk), int64(len(apk)))
		out := personalise(t, apk, "aaaaaaaaaaaaaaaaaaaa")
		if got := inviteIn(t, out); got != "aaaaaaaaaaaaaaaaaaaa" {
			t.Fatalf("padding %d: code %q", padding, got)
		}
		l, _ := readAPKLayout(bytes.NewReader(out), int64(len(out)))
		if (l.CDOffset-l.SigStart)%apkBlockAlign != 0 {
			t.Fatalf("padding %d: signing block is %d bytes, not a multiple of %d", padding, l.CDOffset-l.SigStart, apkBlockAlign)
		}
		if !bytes.Equal(out[:orig.SigStart], apk[:orig.SigStart]) {
			t.Fatalf("padding %d: zip entries changed", padding)
		}
		// Only the offset of the central directory differs in the tail.
		tail := append([]byte{}, out[l.CDOffset:]...)
		binary.LittleEndian.PutUint32(tail[len(tail)-apkEOCDMinSize+16:], uint32(orig.CDOffset))
		if !bytes.Equal(tail, apk[orig.CDOffset:]) {
			t.Fatalf("padding %d: central directory changed", padding)
		}
	}
}

func TestReadAPKLayoutRejectsOtherFiles(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("a.txt")
	w.Write([]byte("hello"))
	zw.Close()
	for name, b := range map[string][]byte{"plain zip": buf.Bytes(), "text": []byte(strings.Repeat("not an apk ", 50)), "empty": nil} {
		if _, err := readAPKLayout(bytes.NewReader(b), int64(len(b))); err == nil {
			t.Errorf("%s accepted as an APK", name)
		}
	}
}

func TestMultiReaderAt(t *testing.T) {
	parts := [][]byte{[]byte("0123456789"), []byte("abc"), []byte("XYZXYZXYZXYZ")}
	var want []byte
	m := &multiReaderAt{}
	for _, p := range parts {
		want = append(want, p...)
		m.parts = append(m.parts, partAt{r: bytes.NewReader(p), n: int64(len(p))})
		m.size += int64(len(p))
	}
	for off := 0; off <= len(want); off++ {
		for n := 0; off+n <= len(want); n++ {
			got := make([]byte, n)
			k, err := m.ReadAt(got, int64(off))
			if err != nil || k != n || !bytes.Equal(got, want[off:off+n]) {
				t.Fatalf("ReadAt(%d bytes at %d) = %q, %d, %v", n, off, got[:k], k, err)
			}
		}
	}
	if _, err := m.ReadAt(make([]byte, 5), int64(len(want)-2)); err != io.EOF {
		t.Fatalf("read past the end: %v", err)
	}
}

// With NGMGMT_TEST_APK set to a release APK and apksigner on PATH (or in ANDROID_HOME), checks
// that Android's own verifier accepts a personalised copy.
func TestPersonalisedRealAPKVerifies(t *testing.T) {
	path := os.Getenv("NGMGMT_TEST_APK")
	if path == "" {
		t.Skip("NGMGMT_TEST_APK not set")
	}
	apksigner := os.Getenv("APKSIGNER")
	if apksigner == "" {
		apksigner = "apksigner"
	}
	apk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := personalise(t, apk, "k7qmk7qmk7qmk7qmk7qm")
	if len(out) != len(apk) {
		t.Errorf("size %d, original %d", len(out), len(apk))
	}
	file := filepath.Join(t.TempDir(), "personal.apk")
	if err := os.WriteFile(file, out, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command(apksigner, "verify", "-v", file).CombinedOutput()
	if err != nil || !strings.Contains(string(res), "Verifies") {
		t.Fatalf("apksigner: %v\n%s", err, res)
	}
	l, _ := readAPKLayout(bytes.NewReader(out), int64(len(out)))
	if v, _ := l.invitePair(); v != "k7qmk7qmk7qmk7qmk7qm" {
		t.Fatalf("code %q", v)
	}
}

// ---------- server ----------

type inviteTest struct {
	t      *testing.T
	srv    *Server
	api    string // device and admin API
	public string // invite links
	tg     *fakeTelegram
}

func newInviteTest(t *testing.T, mod func(*Config)) *inviteTest {
	t.Helper()
	tg := &fakeTelegram{}
	tgs := httptest.NewServer(tg)
	t.Cleanup(tgs.Close)
	cfg := &Config{
		AdminTokenSHA256:  []string{sha256Hex("adm")},
		EnrollTokenSHA256: []string{sha256Hex("enr")},
		DefaultProfile:    "family",
		APKDir:            t.TempDir(),
		Alerts:            AlertsConfig{TelegramBotToken: "123:secret", TelegramChatID: "42", APIURL: tgs.URL},
	}
	if mod != nil {
		mod(cfg)
	}
	srv := NewServer(cfg, openTestStore(t))
	api := httptest.NewServer(srv.Handler())
	t.Cleanup(api.Close)
	pub := httptest.NewServer(srv.PublicHandler())
	t.Cleanup(pub.Close)
	srv.cfg.Public.BaseURL = pub.URL
	it := &inviteTest{t: t, srv: srv, api: api.URL, public: pub.URL, tg: tg}
	it.admin("PUT", "/v1/admin/profiles/family", `{"settings":{"pref_x":"1"},"telemetry":{"probe_sec":600}}`, 200)
	return it
}

func (it *inviteTest) do(method, url, token, ua string, body []byte, want int) []byte {
	it.t.Helper()
	req, _ := http.NewRequest(method, url, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("User-Agent", ua)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		it.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		it.t.Fatalf("%s %s: HTTP %d, want %d: %.300s", method, url, resp.StatusCode, want, out)
	}
	return out
}

func (it *inviteTest) admin(method, path, body string, want int) map[string]any {
	it.t.Helper()
	out := it.do(method, it.api+path, "adm", "ngctl", []byte(body), want)
	m := map[string]any{}
	json.Unmarshal(out, &m)
	return m
}

func (it *inviteTest) invite(body string) (code string) {
	it.t.Helper()
	m := it.admin("POST", "/v1/admin/invites", body, 200)
	code, _ = m["code"].(string)
	if !inviteCodeRe.MatchString(code) || m["url"] != it.public+"/i/"+code {
		it.t.Fatalf("invite: %v", m)
	}
	return code
}

func (it *inviteTest) enroll(deviceID, invite string, want int) map[string]any {
	it.t.Helper()
	body, _ := json.Marshal(map[string]any{"enroll_token": "enr", "device_id": deviceID, "name": "Pixel", "invite": invite,
		"device": map[string]any{"manufacturer": "samsung", "model": "SM-A546B", "android_release": "14", "app_version": "2.3.13-family.6"}})
	out := it.do("POST", it.api+"/v1/enroll", "", "okhttp/5", body, want)
	m := map[string]any{}
	json.Unmarshal(out, &m)
	return m
}

func (it *inviteTest) sync(token string, body map[string]any) map[string]any {
	it.t.Helper()
	b, _ := json.Marshal(body)
	out := it.do("POST", it.api+"/v1/sync", token, "okhttp/5", b, 200)
	m := map[string]any{}
	json.Unmarshal(out, &m)
	return m
}

func (it *inviteTest) device(ref string) map[string]any {
	it.t.Helper()
	return it.admin("GET", "/v1/admin/devices/"+ref, "", 200)
}

func (it *inviteTest) publishAPK(versionCode int, name string, apk []byte) {
	it.t.Helper()
	it.do("PUT", fmt.Sprintf("%s/v1/admin/apks/%d?version_name=%s", it.api, versionCode, name), "adm", "ngctl", apk, 200)
}

func (it *inviteTest) state(code string) string {
	it.t.Helper()
	s, _ := it.admin("GET", "/v1/admin/invites/"+code, "", 200)["state"].(string)
	return s
}

func TestInviteMakesAnApprovedDevice(t *testing.T) {
	it := newInviteTest(t, nil)
	code := it.invite(`{"name":"anna","greeting":"Анна","overrides":{"subscriptions":{"items":[{"url":"https://example.test/sub/1"}]}},"note":"test"}`)

	r := it.enroll("device-aaaaaaaa", code, 200)
	if r["status"] != "approved" || r["invite"] != "claimed" || r["name"] != "anna" {
		t.Fatalf("enroll: %v", r)
	}
	d := it.device("anna")
	if d["id"] != "device-aaaaaaaa" || d["status"] != "approved" || d["profile"] != "family" || d["note"] != "test" {
		t.Fatalf("device: %v", d)
	}
	if ov, _ := json.Marshal(d["overrides"]); !strings.Contains(string(ov), "example.test/sub/1") {
		t.Fatalf("overrides: %s", ov)
	}
	// The device gets its configuration at the very first sync: nobody approves anything.
	s := it.sync(r["device_token"].(string), map[string]any{"state": map[string]any{}})
	if s["status"] != "approved" || s["config"] == nil {
		t.Fatalf("first sync: %v", s)
	}
	if it.state(code) != "claimed" {
		t.Fatalf("invite state %s", it.state(code))
	}

	// The same code from another phone does nothing: that phone waits for approval as before.
	r2 := it.enroll("device-bbbbbbbb", code, 200)
	if r2["status"] != "pending" || r2["invite"] != "used" {
		t.Fatalf("second device: %v", r2)
	}
	// Presented again by its own device (app restarted before it stored the token).
	r3 := it.enroll("device-aaaaaaaa", code, 200)
	if r3["status"] != "approved" || r3["invite"] != "claimed" {
		t.Fatalf("same device again: %v", r3)
	}
	// A device the administrator deleted does not come back with its old code.
	it.admin("DELETE", "/v1/admin/devices/device-aaaaaaaa", "", 200)
	r4 := it.enroll("device-aaaaaaaa", code, 200)
	if r4["status"] != "pending" || r4["invite"] != "used" {
		t.Fatalf("deleted device: %v", r4)
	}
}

func TestInviteThatCannotBeClaimed(t *testing.T) {
	it := newInviteTest(t, nil)

	revoked := it.invite(`{"name":"a"}`)
	it.admin("DELETE", "/v1/admin/invites/a", "", 200)
	if r := it.enroll("device-revoked1", revoked, 200); r["status"] != "pending" || r["invite"] != "revoked" {
		t.Fatalf("revoked: %v", r)
	}

	expired := it.invite(`{"name":"b"}`)
	if _, err := it.srv.st.Exec(`UPDATE invites SET expires_at=? WHERE code=?`, time.Now().Unix()-1, expired); err != nil {
		t.Fatal(err)
	}
	if r := it.enroll("device-expired1", expired, 200); r["status"] != "pending" || r["invite"] != "expired" {
		t.Fatalf("expired: %v", r)
	}
	if r := it.enroll("device-unknown1", "zzzzzzzzzzzzzzzzzzzz", 200); r["status"] != "pending" || r["invite"] != "unknown" {
		t.Fatalf("unknown: %v", r)
	}
	if r := it.enroll("device-garbage1", "'; DROP TABLE invites; --", 200); r["status"] != "pending" || r["invite"] != "unknown" {
		t.Fatalf("garbage: %v", r)
	}

	// Reopening makes the same link work again.
	it.admin("POST", "/v1/admin/invites/b/reopen", `{}`, 200)
	if r := it.enroll("device-expired2", expired, 200); r["status"] != "approved" {
		t.Fatalf("reopened: %v", r)
	}
}

func TestInviteAndDevicesThatExist(t *testing.T) {
	it := newInviteTest(t, nil)

	// A phone that installed an ordinary copy and waits: the code approves it in place.
	p := it.enroll("device-pending1", "", 200)
	if p["status"] != "pending" {
		t.Fatalf("plain enroll: %v", p)
	}
	code := it.invite(`{"name":"max"}`)
	r := it.enroll("device-pending1", code, 200)
	if r["status"] != "approved" || r["invite"] != "claimed" {
		t.Fatalf("pending device with a code: %v", r)
	}
	if d := it.device("max"); d["id"] != "device-pending1" {
		t.Fatalf("device: %v", d)
	}

	// An approved phone that opens somebody's link keeps its own identity and leaves the
	// invite to the person it was made for.
	other := it.invite(`{"name":"dad"}`)
	if r := it.enroll("device-pending1", other, 200); r["status"] != "approved" || r["invite"] != "not_needed" {
		t.Fatalf("approved device with another code: %v", r)
	}
	if d := it.device("device-pending1"); d["name"] != "max" {
		t.Fatalf("renamed: %v", d)
	}
	if it.state(other) != "open" {
		t.Fatalf("invite consumed by an approved device: %s", it.state(other))
	}

	// Names stay unique.
	it.admin("POST", "/v1/admin/invites", `{"name":"MAX"}`, 409)
	it.admin("POST", "/v1/admin/invites", `{"name":"dad"}`, 409)
	it.admin("POST", "/v1/admin/invites", `{"name":"x","profile":"nope"}`, 400)
	it.admin("POST", "/v1/admin/invites", `{"name":"x","platform":"ios"}`, 400)
	it.admin("POST", "/v1/admin/invites", `{"name":""}`, 400)
	it.admin("POST", "/v1/admin/invites", `{"name":"x","overrides":[1]}`, 400)

	// Reopening a used invite moves the old device out of the name's way.
	it.admin("POST", "/v1/admin/invites/max/reopen", `{"ttl_hours":24}`, 200)
	if d := it.device("device-pending1"); d["name"] != "max-old" {
		t.Fatalf("old device after reopen: %v", d)
	}
	if r := it.enroll("device-newphone", code, 200); r["status"] != "approved" {
		t.Fatalf("new phone on a reopened invite: %v", r)
	}
}

func TestInvitePageDownloadAndProgress(t *testing.T) {
	it := newInviteTest(t, nil)
	apk := fakeAPK(t, 2000, "v6")
	it.publishAPK(1000758, "2.3.13-family.6", apk)
	code := it.invite(`{"name":"anna","greeting":"Анна"}`)
	page := it.public + "/i/" + code

	// The messenger's preview fetch is not the person.
	it.do("GET", page, "", botUA, nil, 200)
	if st := it.admin("GET", "/v1/admin/invites/anna", "", 200)["stages"].(map[string]any); len(st) != 0 {
		t.Fatalf("stages after a bot visit: %v", st)
	}

	html := string(it.do("GET", page, "", androidUA, nil, 200))
	for _, want := range []string{"Анна, здравствуйте!", `href="/i/` + code + `/app.apk"`, "2.3.13-family.6", `data-view="install"`,
		"intent://invite/" + code + "#Intent;scheme=familyvpn;package=com.v2ray.ang.family;"} {
		if !strings.Contains(html, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(html, "ZgotmplZ") {
		t.Error("the template rejected a URL")
	}
	if en := string(it.do("GET", page+"?lang=en", "", androidUA, nil, 200)); !strings.Contains(en, "Download the app") {
		t.Error("no English page")
	}
	if d := string(it.do("GET", page, "", desktopUA, nil, 200)); !strings.Contains(d, `data-view="wrong_device"`) || !strings.Contains(d, page) {
		t.Error("desktop page does not send the person to the phone")
	}
	if d := string(it.do("GET", page, "", iphoneUA, nil, 200)); !strings.Contains(d, "iPhone") || strings.Contains(d, `id="dl"`) {
		t.Error("iPhone page")
	}

	got := it.do("GET", page+"/app.apk", "", androidUA, nil, 200)
	if len(got) != len(apk) || inviteIn(t, got) != code {
		t.Fatalf("downloaded APK: %d bytes (original %d), code %q", len(got), len(apk), inviteIn(t, got))
	}
	// A download manager resumes with a Range request.
	req, _ := http.NewRequest("GET", page+"/app.apk", nil)
	req.Header.Set("Range", "bytes=100-199")
	req.Header.Set("User-Agent", androidUA)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	part, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 206 || !bytes.Equal(part, got[100:200]) {
		t.Fatalf("range: HTTP %d, %d bytes", resp.StatusCode, len(part))
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "FamilyVPN.apk") || resp.Header.Get("Content-Type") != apkMimeType {
		t.Fatalf("headers: %v", resp.Header)
	}

	status := func() map[string]any {
		m := map[string]any{}
		json.Unmarshal(it.do("GET", page+"/status", "", androidUA, nil, 200), &m)
		return m
	}
	if s := status(); s["state"] != "open" || fmt.Sprint(s["stages"]) != "map[downloaded:true opened:true]" {
		t.Fatalf("status before install: %v", s)
	}

	r := it.enroll("device-aaaaaaaa", inviteIn(t, got), 200)
	tok := r["device_token"].(string)
	s1 := it.sync(tok, map[string]any{"state": map[string]any{"vpn": map[string]any{"running": false}}})
	version := s1["config_version"].(string)
	if s := status(); fmt.Sprint(s["stages"]) != "map[downloaded:true enrolled:true opened:true]" || s["state"] != "claimed" {
		t.Fatalf("status after install: %v", s)
	}
	it.sync(tok, map[string]any{"applied_version": version, "state": map[string]any{"vpn": map[string]any{"running": true}}})
	if s := status(); fmt.Sprint(s["stages"]) != "map[applied:true downloaded:true enrolled:true opened:true vpn_on:true]" {
		t.Fatalf("status at the end: %v", s)
	}
	if it.srv.watchedInvite("device-aaaaaaaa") != "" {
		t.Error("a finished invite is still watched")
	}

	// Once claimed the link serves no app and shows progress only.
	it.do("GET", page+"/app.apk", "", androidUA, nil, 410)
	if done := string(it.do("GET", page, "", androidUA, nil, 200)); !strings.Contains(done, `data-view="progress"`) || strings.Contains(done, `id="dl"`) {
		t.Error("claimed page still offers the download")
	}

	it.srv.alerts.wait()
	texts := strings.Join(it.tg.texts(), "\n---\n")
	for _, want := range []string{"🔗 anna: opened the invite link", "⬇️ anna: downloaded the app",
		"📲 anna: the app is installed and got its settings\nsamsung SM-A546B · Android 14 · app 2.3.13-family.6", "✅ anna: VPN is on"} {
		if !strings.Contains(texts, want) {
			t.Errorf("no Telegram message %q in:\n%s", want, texts)
		}
	}
	if n := len(it.tg.texts()); n != 4 {
		t.Errorf("%d Telegram messages, want 4:\n%s", n, texts)
	}
}

func TestInviteLinksThatDoNotWork(t *testing.T) {
	it := newInviteTest(t, nil)
	it.publishAPK(1000758, "2.3.13-family.6", fakeAPK(t, 2000, "v6"))
	code := it.invite(`{"name":"anna"}`)
	it.admin("DELETE", "/v1/admin/invites/anna", "", 200)
	page := it.public + "/i/" + code
	if h := string(it.do("GET", page, "", androidUA, nil, 410)); !strings.Contains(h, "Ссылка больше не действует") {
		t.Error("closed page")
	}
	it.do("GET", page+"/app.apk", "", androidUA, nil, 410)
	it.srv.alerts.wait()
	if texts := strings.Join(it.tg.texts(), "\n"); !strings.Contains(texts, "⚠️ anna: opened the invite link, but it is revoked") {
		t.Errorf("no warning about a dead link: %s", texts)
	}

	// No APK published for an open invite: the page says so instead of a dead button.
	it2 := newInviteTest(t, nil)
	c2 := it2.invite(`{"name":"dad"}`)
	if h := string(it2.do("GET", it2.public+"/i/"+c2, "", androidUA, nil, 503)); !strings.Contains(h, "Приложение пока недоступно") {
		t.Error("unavailable page")
	}

	// Unknown codes: 404, then a limit.
	for i := 0; i < 10; i++ {
		it.do("GET", it.public+"/i/aaaaaaaaaaaaaaaaaaaa", "", androidUA, nil, 404)
	}
	it.do("GET", it.public+"/i/aaaaaaaaaaaaaaaaaaaa", "", androidUA, nil, 429)
	it.do("GET", it.public+"/i/aaaaaaaaaaaaaaaaaaaa/app.apk", "", androidUA, nil, 429)
	it.do("GET", it.public+"/", "", androidUA, nil, 404)
	it.do("GET", it.public+"/v1/admin/devices", "adm", androidUA, nil, 404)
}

func TestPhoneWithoutCodeMatchesTheOneOpenInvite(t *testing.T) {
	setup := func(mod func(*Config)) (*inviteTest, string) {
		it := newInviteTest(t, mod)
		it.publishAPK(1000758, "2.3.13-family.6", fakeAPK(t, 2000, "v6"))
		code := it.invite(`{"name":"anna"}`)
		return it, code
	}
	fetch := func(it *inviteTest, code string) {
		it.do("GET", it.public+"/i/"+code+"/app.apk", "", androidUA, nil, 200)
	}

	it, code := setup(nil)
	if r := it.enroll("device-early001", "", 200); r["status"] != "pending" {
		t.Fatalf("matched before any download: %v", r)
	}
	fetch(it, code)
	if r := it.enroll("device-aaaaaaaa", "", 200); r["status"] != "approved" || r["invite"] != "matched" || r["name"] != "anna" {
		t.Fatalf("no match: %v", r)
	}
	if r := it.enroll("device-bbbbbbbb", "", 200); r["status"] != "pending" {
		t.Fatalf("matched twice: %v", r)
	}

	// Two open invites: nobody can tell whose phone it is.
	it, code = setup(nil)
	it.invite(`{"name":"boris"}`)
	fetch(it, code)
	if r := it.enroll("device-aaaaaaaa", "", 200); r["status"] != "pending" {
		t.Fatalf("matched with two open invites: %v", r)
	}

	// Too long after the download.
	it, code = setup(nil)
	fetch(it, code)
	old := time.Now().Add(-inviteMatchWindow - time.Minute).Unix()
	if _, err := it.srv.st.Exec(`UPDATE invites SET stages=json_set(stages, '$.downloaded', ?) WHERE code=?`, old, code); err != nil {
		t.Fatal(err)
	}
	if r := it.enroll("device-aaaaaaaa", "", 200); r["status"] != "pending" {
		t.Fatalf("matched after the window: %v", r)
	}

	// Another address.
	it, code = setup(nil)
	fetch(it, code)
	if _, err := it.srv.st.Exec(`UPDATE invites SET last_ip='203.0.113.9' WHERE code=?`, code); err != nil {
		t.Fatal(err)
	}
	if r := it.enroll("device-aaaaaaaa", "", 200); r["status"] != "pending" {
		t.Fatalf("matched from another address: %v", r)
	}

	// Turned off.
	it, code = setup(func(c *Config) { c.Public.NoAutoMatch = true })
	fetch(it, code)
	if r := it.enroll("device-aaaaaaaa", "", 200); r["status"] != "pending" {
		t.Fatalf("matched although turned off: %v", r)
	}
}

func TestAPKStoreAndUpdateAnnouncement(t *testing.T) {
	it := newInviteTest(t, nil)
	v6, v7 := fakeAPK(t, 2000, "v6"), fakeAPK(t, 2000, "v7")
	it.do("PUT", it.api+"/v1/admin/apks/1000758", "adm", "ngctl", []byte("not an apk at all"), 400)
	it.do("PUT", it.api+"/v1/admin/apks/1000758?sha256=00", "adm", "ngctl", v6, 400)
	it.publishAPK(1000758, "2.3.13-family.6", v6)
	it.publishAPK(1000759, "2.3.13-family.7", v7)

	code := it.invite(`{"name":"anna"}`)
	r := it.enroll("device-aaaaaaaa", code, 200)
	tok := r["device_token"].(string)

	// Nothing announced: no update offered; a new phone gets the newest file.
	if s := it.sync(tok, map[string]any{}); dig(s, "agent", "android_update") != nil {
		t.Fatalf("update offered without an announcement: %v", s["agent"])
	}
	c2 := it.invite(`{"name":"dad"}`)
	if got := it.do("GET", it.public+"/i/"+c2+"/app.apk", "", androidUA, nil, 200); !bytes.Contains(got, []byte("v7")) {
		t.Fatal("the invite does not serve the newest APK")
	}

	// The profile announces .6: installed apps are offered it with what they need to check
	// the file, and a new phone gets that version, not the newer one still under test.
	it.admin("PATCH", "/v1/admin/profiles/family", `{"telemetry":{"android_update":{"version_code":1000758}}}`, 200)
	s := it.sync(tok, map[string]any{})
	u, _ := dig(s, "agent", "android_update").(map[string]any)
	if u == nil || u["version_code"] != float64(1000758) || u["version_name"] != "2.3.13-family.6" || u["mode"] != "auto" ||
		u["sha256"] != sha256HexBytes(v6) || u["size"] != float64(len(v6)) {
		t.Fatalf("announcement: %v", u)
	}
	if got := it.do("GET", it.public+"/i/"+c2+"/app.apk", "", androidUA, nil, 200); !bytes.Contains(got, []byte("v6")) {
		t.Fatal("the invite does not serve the announced APK")
	}
	// One device tries .7 first.
	it.admin("PATCH", "/v1/admin/devices/anna/overrides", `{"telemetry":{"android_update":{"version_code":1000759,"mode":"prompt"}}}`, 200)
	u, _ = dig(it.sync(tok, map[string]any{}), "agent", "android_update").(map[string]any)
	if u["version_code"] != float64(1000759) || u["mode"] != "prompt" || u["sha256"] != sha256HexBytes(v7) {
		t.Fatalf("per-device announcement: %v", u)
	}

	// The device downloads over its own channel; a pending or unknown device cannot.
	got := it.do("GET", it.api+"/v1/apk/1000759", tok, "okhttp/5", nil, 200)
	if !bytes.Equal(got, v7) {
		t.Fatal("device download differs from the upload")
	}
	req, _ := http.NewRequest("GET", it.api+"/v1/apk/1000759", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-", len(v7)-50))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	part, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 206 || !bytes.Equal(part, v7[len(v7)-50:]) {
		t.Fatalf("resume: HTTP %d, %d bytes", resp.StatusCode, len(part))
	}
	it.do("GET", it.api+"/v1/apk/1000759", "", "okhttp/5", nil, 401)
	it.do("GET", it.api+"/v1/apk/1", tok, "okhttp/5", nil, 404)
	it.admin("DELETE", "/v1/admin/invites/dad", "", 200) // or this phone would be matched to it
	pending := it.enroll("device-pending1", "", 200)
	it.do("GET", it.api+"/v1/apk/1000759", pending["device_token"].(string), "okhttp/5", nil, 403)

	// An announced version that was deleted is not offered: the app would only fail on it.
	it.admin("DELETE", "/v1/admin/apks/1000759", "", 200)
	if s := it.sync(tok, map[string]any{}); dig(s, "agent", "android_update") != nil {
		t.Fatalf("a deleted version is still offered: %v", s["agent"])
	}
	if _, err := os.Stat(it.srv.apks.path(1000759)); !os.IsNotExist(err) {
		t.Fatalf("file of the deleted version: %v", err)
	}

	// A restart finds the published files again.
	again := NewServer(it.srv.cfg, it.srv.st)
	if a := again.apks.info(1000758); a == nil || a.SHA256 != sha256HexBytes(v6) {
		t.Fatalf("after restart: %v", a)
	}
	it.admin("POST", "/v1/admin/devices/anna/commands", `{"type":"update_app"}`, 200)
}

func sha256HexBytes(b []byte) string { return sha256Hex(string(b)) }
