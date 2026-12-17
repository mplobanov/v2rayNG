package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// get is a request to the invite listener with extra headers; it returns status and body.
func (it *inviteTest) get(path string, header map[string]string) (int, []byte) {
	it.t.Helper()
	req, _ := http.NewRequest("GET", it.public+path, nil)
	req.Header.Set("User-Agent", androidUA)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		it.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (it *inviteTest) alerts() string {
	it.srv.alerts.wait()
	return strings.Join(it.tg.texts(), "\n")
}

func TestCodelessMatchIsForNewInstallsOnly(t *testing.T) {
	setup := func() (*inviteTest, string) {
		it := newInviteTest(t, nil)
		it.publishAPK(1000758, "2.3.13-family.6", fakeAPK(t, 2000, "v6"))
		code := it.invite(`{"name":"anna"}`)
		return it, code
	}
	fetch := func(it *inviteTest, code string) {
		it.do("GET", it.public+"/i/"+code+"/app.apk", "", androidUA, nil, 200)
	}

	// A phone the server already knows (it waited for approval before the download) shares the
	// address with anna; it must not become anna.
	it, code := setup()
	it.enroll("device-neighbour", "", 200)
	fetch(it, code)
	if r := it.enroll("device-neighbour", "", 200); r["status"] != "pending" || r["invite"] != nil {
		t.Fatalf("a known phone took the invite: %v", r)
	}
	if it.state(code) != "open" {
		t.Fatalf("invite is %s", it.state(code))
	}

	// A phone that shows somebody's used code gets no second chance through matching.
	it, code = setup()
	used := it.invite(`{"name":"boris"}`)
	it.enroll("device-boris01", used, 200)
	fetch(it, code)
	if r := it.enroll("device-stranger1", used, 200); r["status"] != "pending" || r["invite"] != "used" {
		t.Fatalf("a used code led to a match: %v", r)
	}
	if it.state(code) != "open" {
		t.Fatalf("invite is %s", it.state(code))
	}
	if a := it.alerts(); !strings.Contains(a, "invite code that is already used by another phone") {
		t.Errorf("the administrator was not told about the refused code: %s", a)
	}
	// The app presents the code at every enrollment: one message, not one per attempt.
	it.enroll("device-stranger1", used, 200)
	if n := strings.Count(it.alerts(), "already used by another phone"); n != 1 {
		t.Errorf("%d messages about the same refused code", n)
	}

	// A real match says how it came about.
	it, code = setup()
	fetch(it, code)
	if r := it.enroll("device-newphone1", "", 200); r["invite"] != "matched" {
		t.Fatalf("no match: %v", r)
	}
	if a := it.alerts(); !strings.Contains(a, "without an invite code") {
		t.Errorf("a match is reported like a claim by code: %s", a)
	}
}

func TestUnknownCodeLooksLikeAnyOtherPath(t *testing.T) {
	it := newInviteTest(t, func(c *Config) { c.Public.Contact = "Напишите мне в Telegram" })
	_, other := it.get("/nothing-here", nil)
	for _, path := range []string{"/i/aaaaaaaaaaaaaaaaaaaa", "/i/x", "/i/aaaaaaaaaaaaaaaaaaaa/status"} {
		status, body := it.get(path, nil)
		if status != 404 || !bytes.Equal(body, other) {
			t.Errorf("%s: HTTP %d %q, want the plain 404 %q", path, status, body, other)
		}
		if s := string(body); strings.Contains(s, "VPN") || strings.Contains(s, "мне") || strings.Contains(s, "<html") {
			t.Errorf("%s tells a stranger what this server is: %q", path, s)
		}
	}
}

func TestDeadLinkAlertsOnce(t *testing.T) {
	it := newInviteTest(t, nil)
	it.publishAPK(1000758, "2.3.13-family.6", fakeAPK(t, 2000, "v6"))
	code := it.invite(`{"name":"anna"}`)
	it.admin("DELETE", "/v1/admin/invites/anna", "", 200)
	for i := 0; i < 5; i++ {
		if status, _ := it.get("/i/"+code, nil); status != 410 {
			t.Fatalf("HTTP %d", status)
		}
	}
	if n := strings.Count(it.alerts(), "opened the invite link, but it is revoked"); n != 1 {
		t.Errorf("%d messages for one dead link opened five times", n)
	}
}

func TestDownloadedMeansTheEndOfTheFile(t *testing.T) {
	it := newInviteTest(t, nil)
	apk := fakeAPK(t, 2000, "v6")
	it.publishAPK(1000758, "2.3.13-family.6", apk)
	code := it.invite(`{"name":"anna"}`)
	stage := func() bool {
		st, _ := it.admin("GET", "/v1/admin/invites/"+code, "", 200)["stages"].(map[string]any)
		return st["downloaded"] != nil
	}

	if status, body := it.get("/i/"+code+"/app.apk", map[string]string{"Range": "bytes=0-0"}); status != 206 || len(body) != 1 {
		t.Fatalf("probe: HTTP %d, %d bytes", status, len(body))
	}
	if stage() {
		t.Fatal("one byte counted as a download")
	}
	if status, _ := it.get("/i/"+code+"/app.apk", map[string]string{"Range": "bytes=100-4999"}); status != 206 {
		t.Fatalf("middle: HTTP %d", status)
	}
	if stage() {
		t.Fatal("a piece from the middle counted as a download")
	}
	// A download that resumes after an interruption asks for the rest.
	if status, body := it.get("/i/"+code+"/app.apk", map[string]string{"Range": "bytes=5000-"}); status != 206 || len(body) != len(apk)-5000 {
		t.Fatalf("rest: HTTP %d, %d bytes", status, len(body))
	}
	if !stage() {
		t.Fatal("the rest of the file did not count as a download")
	}
}

func TestClaimTakesAFreeName(t *testing.T) {
	it := newInviteTest(t, nil)
	code := it.invite(`{"name":"anna"}`)
	// Another phone gets the same name after the invite was made.
	it.enroll("device-other001", "", 200)
	it.admin("PATCH", "/v1/admin/devices/device-other001", `{"name":"anna","status":"approved"}`, 200)
	r := it.enroll("device-anna1", code, 200)
	if r["status"] != "approved" || r["name"] != "anna-2" {
		t.Fatalf("enrolled as %v", r)
	}
	if d := it.device("device-anna1"); d["name"] != "anna-2" {
		t.Fatalf("device name %v", d["name"])
	}
}

func TestAPKDownloadSlots(t *testing.T) {
	it := newInviteTest(t, nil)
	var held []func()
	for i := 0; i < apkStreamsPerCode; i++ {
		release, ok := it.srv.apkSlot("one")
		if !ok {
			t.Fatalf("slot %d refused", i)
		}
		held = append(held, release)
	}
	if _, ok := it.srv.apkSlot("one"); ok {
		t.Fatal("one invite got more downloads than its share")
	}
	if release, ok := it.srv.apkSlot("two"); !ok {
		t.Fatal("another invite was shut out")
	} else {
		release()
	}
	held[0]()
	if release, ok := it.srv.apkSlot("one"); !ok {
		t.Fatal("a released slot was not given out again")
	} else {
		release()
	}
	for _, release := range held[1:] {
		release()
	}
	if it.srv.apkTotal != 0 || len(it.srv.apkByCode) != 0 {
		t.Fatalf("slots leaked: %d, %v", it.srv.apkTotal, it.srv.apkByCode)
	}
}

func TestRateKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":            "203.0.113.7",
		"2001:db8:1:2:aaaa::1":   "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb::2":   "2001:db8:1:2::/64",
		"::ffff:203.0.113.7":     "::ffff:203.0.113.7",
		"not an address":         "not an address",
		"2001:db8:1:3:aaaa::1":   "2001:db8:1:3::/64",
		"fe80::1%eth0":           "fe80::/64",
		"2001:db8:ffff:ffff::":   "2001:db8:ffff:ffff::/64",
		"198.51.100.200":         "198.51.100.200",
		"2001:db8::":             "2001:db8::/64",
		"2001:db8:0:0:1:2:3:4":   "2001:db8::/64",
		"2001:db8:0:1:1:2:3:4":   "2001:db8:0:1::/64",
		"2001:0db8:0000:0001::9": "2001:db8:0:1::/64",
	} {
		if got := rateKey(in); got != want {
			t.Errorf("rateKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRepublishedVersionGetsItsOwnLayout(t *testing.T) {
	it := newInviteTest(t, nil)
	first := fakeAPK(t, 2000, "first")
	it.publishAPK(1000758, "2.3.13-family.6", first)
	code := it.invite(`{"name":"anna"}`)
	_, got := it.get("/i/"+code+"/app.apk", nil)
	if inviteIn(t, got) != code || !bytes.Contains(got, []byte("first")) {
		t.Fatal("first publish not served")
	}
	// The same version code again, another file of another size: nothing of the first one's
	// layout may be used for it.
	second := fakeAPK(t, 6000, "second")
	it.publishAPK(1000758, "2.3.13-family.6", second)
	_, got = it.get("/i/"+code+"/app.apk", nil)
	if len(got) != len(second) || inviteIn(t, got) != code || !bytes.Contains(got, []byte("second")) || bytes.Contains(got, []byte("first")) {
		t.Fatalf("after republishing: %d bytes (file has %d), code %q", len(got), len(second), inviteIn(t, got))
	}
}

func TestRevokeIsRefusedOnceClaimed(t *testing.T) {
	it := newInviteTest(t, nil)
	code := it.invite(`{"name":"anna"}`)
	it.enroll("device-anna1", code, 200)
	it.admin("DELETE", "/v1/admin/invites/"+code, "", 409)
	if it.state(code) != "claimed" {
		t.Fatalf("invite is %s", it.state(code))
	}
	if d := it.device("device-anna1"); d["status"] != "approved" {
		t.Fatalf("device %v", d["status"])
	}
}

// With NGMGMT_TEST_APK set to a release APK and apksigner available, checks the rare case of a
// build whose signing block has no padding to take the invite from: the block grows, the
// central directory moves, and Android's verifier must still accept the file.
func TestPersonalisedRealAPKWithoutPaddingVerifies(t *testing.T) {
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
	l, err := readAPKLayout(bytes.NewReader(apk), int64(len(apk)))
	if err != nil {
		t.Fatal(err)
	}
	// The same APK as a signer without padding would have written it.
	var pairs []apkPair
	for _, p := range l.Pairs {
		if p.ID != apkPaddingID {
			pairs = append(pairs, p)
		}
	}
	block := buildAPKSigBlock(pairs)
	bare := append([]byte{}, apk[:l.SigStart]...)
	bare = append(bare, block...)
	bare = append(bare, l.Tail...)
	binary.LittleEndian.PutUint32(bare[len(bare)-len(l.Tail)+l.eocd+16:], uint32(l.SigStart)+uint32(len(block)))

	verify := func(name string, b []byte) {
		t.Helper()
		file := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(file, b, 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := exec.Command(apksigner, "verify", "-v", file).CombinedOutput()
		if err != nil || !strings.Contains(string(res), "Verifies") {
			t.Fatalf("%s: apksigner: %v\n%s", name, err, res)
		}
	}
	verify("bare.apk", bare)
	out := personalise(t, bare, "k7qmk7qmk7qmk7qmk7qm")
	if len(out) == len(bare) {
		t.Fatal("the test did not reach the path where the block grows")
	}
	verify("personal.apk", out)
	got, _ := readAPKLayout(bytes.NewReader(out), int64(len(out)))
	if v, _ := got.invitePair(); v != "k7qmk7qmk7qmk7qmk7qm" {
		t.Fatalf("code %q", v)
	}
}
