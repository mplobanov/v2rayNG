package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// An invite is a device prepared before its phone exists: the name, profile and overrides the
// phone will get, and a code. The administrator sends the person a link with the code
// (public.go serves it); the copy of the app they download from that link carries the code
// (apk.go), the app presents it when it enrolls, and the device is created already approved.
// The person never waits for the administrator.
//
// One invite makes one device. A code presented again by another phone, after the expiry or
// after a revoke changes nothing: that phone enrolls as "pending", as phones always have.

const (
	// 32 characters, none of them easy to confuse; 20 of them carry 100 random bits.
	inviteAlphabet   = "abcdefghijkmnpqrstuvwxyz23456789"
	inviteCodeLen    = 20
	inviteDefaultTTL = 7 * 24 * time.Hour
	inviteMaxTTL     = 90 * 24 * time.Hour
	// A phone without a code is matched to the one open invite only this soon after that
	// invite's app was fetched from the same address.
	inviteMatchWindow = 30 * time.Minute
)

var (
	inviteCodeRe   = regexp.MustCompile(`^[a-z2-9]{16,40}$`)
	invitePrefixRe = regexp.MustCompile(`^[a-z2-9]{4,40}$`)
)

// Stages of an invite, in the order a person goes through them.
var inviteStages = []string{"opened", "downloaded", "enrolled", "applied", "vpn_on"}

func newInviteCode() string {
	b := make([]byte, inviteCodeLen)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = inviteAlphabet[b[i]&31]
	}
	return string(b)
}

type Invite struct {
	Code      string
	Name      string
	Greeting  string
	Platform  string
	Profile   string
	Overrides string
	Note      string
	CreatedAt int64
	ExpiresAt int64
	RevokedAt int64
	DeviceID  string
	ClaimedAt int64
	Stages    string
	LastIP    string
	LastUA    string
}

const inviteCols = `code, name, greeting, platform, profile, overrides, note, created_at, expires_at, revoked_at,
 device_id, claimed_at, stages, last_ip, last_ua`

func scanInvite(r interface{ Scan(...any) error }) (*Invite, error) {
	i := &Invite{}
	err := r.Scan(&i.Code, &i.Name, &i.Greeting, &i.Platform, &i.Profile, &i.Overrides, &i.Note, &i.CreatedAt,
		&i.ExpiresAt, &i.RevokedAt, &i.DeviceID, &i.ClaimedAt, &i.Stages, &i.LastIP, &i.LastUA)
	return i, err
}

// state is "open" (a phone can still claim it), "claimed", "revoked" or "expired".
func (i *Invite) state(now int64) string {
	switch {
	case i.DeviceID != "":
		return "claimed"
	case i.RevokedAt > 0:
		return "revoked"
	case i.ExpiresAt <= now:
		return "expired"
	}
	return "open"
}

// stageMap is stage name -> unix time it was first reached.
func (i *Invite) stageMap() map[string]int64 {
	m := map[string]int64{}
	_ = json.Unmarshal([]byte(i.Stages), &m)
	return m
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), n == float64(int64(n))
	case int64:
		return n, true
	case int:
		return int64(n), true
	case json.Number:
		x, err := n.Int64()
		return x, err == nil
	}
	return 0, false
}

func (s *Server) inviteURL(code string) string {
	if s.cfg.Public.BaseURL == "" {
		return ""
	}
	return strings.TrimRight(s.cfg.Public.BaseURL, "/") + "/i/" + code
}

// inviteAPK is the app version an invite's link serves: the one its profile announces to
// installed apps (telemetry.android_update), so a new phone gets what the family runs and not
// a build still under test on one device; the newest published one when nothing is announced.
func (s *Server) inviteAPK(q queryer, inv *Invite) (*apkInfo, error) {
	if eff, err := s.effectiveConfig(q, &Device{Profile: inv.Profile, Overrides: inv.Overrides}); err == nil {
		if u, ok := eff.Telemetry["android_update"].(map[string]any); ok {
			if vc, ok := asInt64(u["version_code"]); ok {
				if a := s.apks.info(vc); a != nil {
					return a, nil
				}
			}
		}
	}
	return s.newestAPK(q)
}

func (s *Server) inviteJSON(q queryer, inv *Invite) map[string]any {
	now := time.Now().Unix()
	stages := map[string]any{}
	for k, ts := range inv.stageMap() {
		stages[k] = s.iso(float64(ts))
	}
	out := map[string]any{
		"code":       inv.Code,
		"name":       inv.Name,
		"greeting":   inv.Greeting,
		"platform":   inv.Platform,
		"profile":    inv.Profile,
		"overrides":  rawOrEmpty(inv.Overrides),
		"note":       inv.Note,
		"state":      inv.state(now),
		"created_at": s.iso(float64(inv.CreatedAt)),
		"expires_at": s.iso(float64(inv.ExpiresAt)),
		"url":        s.inviteURL(inv.Code),
		"stages":     stages,
		"last_ip":    inv.LastIP,
		"last_ua":    inv.LastUA,
	}
	if inv.RevokedAt > 0 {
		out["revoked_at"] = s.iso(float64(inv.RevokedAt))
	}
	if inv.DeviceID != "" {
		out["device_id"] = inv.DeviceID
		out["claimed_at"] = s.iso(float64(inv.ClaimedAt))
		var name, status string
		if err := q.QueryRow(`SELECT name, status FROM devices WHERE id=?`, inv.DeviceID).Scan(&name, &status); err == nil {
			out["device_name"] = name
			out["device_status"] = status
		}
	}
	if inv.Platform == "android" {
		if a, err := s.inviteAPK(q, inv); err == nil {
			out["apk"] = map[string]any{"version_code": a.VersionCode, "version_name": a.VersionName}
		} else {
			out["apk"] = nil
			if inv.state(now) == "open" {
				out["warning"] = "no APK is published: the link cannot serve the app (ngctl apk publish <file.apk>)"
			}
		}
	}
	if out["url"] == "" && inv.state(now) == "open" {
		out["warning"] = "the server has no public.base_url: there is no link to send"
	}
	return out
}

// resolveInvite accepts a code, a unique code prefix, or a name. Among invites with the same
// name the open one wins, then the newest.
func (s *Server) resolveInvite(q interface {
	Query(string, ...any) (*sql.Rows, error)
}, ref string) (*Invite, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errf(400, "invite reference required")
	}
	prefix := "" // matches no code
	if invitePrefixRe.MatchString(ref) {
		prefix = ref + "%"
	}
	rows, err := q.Query(`SELECT `+inviteCols+` FROM invites WHERE code=? OR code LIKE ? OR lower(name)=lower(?) ORDER BY created_at DESC`,
		ref, prefix, ref)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().Unix()
	var byCode, byName []*Invite
	for rows.Next() {
		inv, err := scanInvite(rows)
		if err != nil {
			return nil, err
		}
		if inv.Code == ref {
			return inv, nil
		}
		if strings.EqualFold(inv.Name, ref) {
			byName = append(byName, inv)
		} else {
			byCode = append(byCode, inv)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, inv := range byName {
		if inv.state(now) == "open" {
			return inv, nil
		}
	}
	if len(byName) > 0 {
		return byName[0], nil
	}
	switch len(byCode) {
	case 0:
		return nil, errf(404, "no invite matches %q", ref)
	case 1:
		return byCode[0], nil
	}
	return nil, errf(409, "%q is ambiguous (%d invites)", ref, len(byCode))
}

func (s *Server) withInvite(w http.ResponseWriter, r *http.Request) (*Invite, bool) {
	inv, err := s.resolveInvite(s.st.db, r.PathValue("ref"))
	if err != nil {
		writeErr(w, err)
		return nil, false
	}
	return inv, true
}

func inviteTTL(hours int) (time.Duration, error) {
	if hours == 0 {
		return inviteDefaultTTL, nil
	}
	ttl := time.Duration(hours) * time.Hour
	if hours < 0 || ttl > inviteMaxTTL {
		return 0, errf(400, "ttl_hours must be 1..%d", int(inviteMaxTTL/time.Hour))
	}
	return ttl, nil
}

func (s *Server) adminInviteCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string          `json:"name"`
		Greeting  string          `json:"greeting"`
		Platform  string          `json:"platform"`
		Profile   string          `json:"profile"`
		Overrides json.RawMessage `json:"overrides"`
		Note      string          `json:"note"`
		TTLHours  int             `json:"ttl_hours"`
	}
	if err := readJSON(r, 1<<20, &req); err != nil {
		writeErr(w, err)
		return
	}
	inv := &Invite{
		Code:     newInviteCode(),
		Name:     strings.TrimSpace(req.Name),
		Greeting: strings.TrimSpace(req.Greeting),
		Platform: strings.ToLower(strings.TrimSpace(req.Platform)),
		Profile:  strings.TrimSpace(req.Profile),
		Note:     req.Note,
		Stages:   "{}",
	}
	if inv.Name == "" || len(inv.Name) > 64 || strings.ContainsAny(inv.Name, "\r\n\t") {
		writeErr(w, errf(400, "name is required: the device's name, up to 64 characters"))
		return
	}
	if len(inv.Greeting) > 64 {
		writeErr(w, errf(400, "greeting: up to 64 characters"))
		return
	}
	if inv.Platform == "" {
		inv.Platform = "android"
	}
	if inv.Platform != "android" {
		writeErr(w, errf(400, "platform %q: invite links are implemented for android only", inv.Platform))
		return
	}
	if inv.Profile == "" {
		inv.Profile = s.cfg.DefaultProfile
	}
	inv.Overrides = strings.TrimSpace(string(req.Overrides))
	if inv.Overrides == "" || inv.Overrides == "null" {
		inv.Overrides = "{}"
	}
	if _, err := parseObject(inv.Overrides); err != nil {
		writeErr(w, errf(400, "overrides must be a JSON object: %v", err))
		return
	}
	ttl, err := inviteTTL(req.TTLHours)
	if err != nil {
		writeErr(w, err)
		return
	}
	now := time.Now()
	inv.CreatedAt, inv.ExpiresAt = now.Unix(), now.Add(ttl).Unix()
	err = s.st.Write(func(tx *sql.Tx) error {
		if _, chain, err := s.loadProfileChain(tx, inv.Profile); err != nil {
			return errf(400, "%v", err)
		} else if len(chain) == 0 {
			return errf(400, "profile %q does not exist", inv.Profile)
		}
		// Names are how devices are referred to: two of the same name would be ambiguous.
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM devices WHERE lower(name)=lower(?)`, inv.Name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errf(409, "a device named %q exists: rename or delete it, or choose another name", inv.Name)
		}
		if err := tx.QueryRow(`SELECT COUNT(*) FROM invites WHERE lower(name)=lower(?) AND device_id='' AND revoked_at=0 AND expires_at>?`,
			inv.Name, now.Unix()).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errf(409, "an open invite named %q exists: revoke it first, or send its link", inv.Name)
		}
		if _, err := tx.Exec(`INSERT INTO invites(code, name, greeting, platform, profile, overrides, note, created_at, expires_at)
			VALUES(?,?,?,?,?,?,?,?,?)`, inv.Code, inv.Name, inv.Greeting, inv.Platform, inv.Profile, inv.Overrides, inv.Note,
			inv.CreatedAt, inv.ExpiresAt); err != nil {
			return err
		}
		return s.audit(tx, "invite:"+inv.Name, "create", "", fmt.Sprintf(`{"profile":%q,"platform":%q}`, inv.Profile, inv.Platform))
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, s.inviteJSON(s.st.db, inv))
}

func (s *Server) adminInvites(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.db.Query(`SELECT ` + inviteCols + ` FROM invites ORDER BY created_at DESC LIMIT 500`)
	if err != nil {
		writeErr(w, err)
		return
	}
	var all []*Invite
	for rows.Next() {
		inv, err := scanInvite(rows)
		if err != nil {
			rows.Close()
			writeErr(w, err)
			return
		}
		all = append(all, inv)
	}
	rows.Close()
	open := r.URL.Query().Get("state")
	now := time.Now().Unix()
	out := []map[string]any{}
	for _, inv := range all {
		if open != "" && inv.state(now) != open {
			continue
		}
		out = append(out, s.inviteJSON(s.st.db, inv))
	}
	writeJSON(w, 200, out)
}

func (s *Server) adminInvite(w http.ResponseWriter, r *http.Request) {
	inv, ok := s.withInvite(w, r)
	if !ok {
		return
	}
	writeJSON(w, 200, s.inviteJSON(s.st.db, inv))
}

// adminInviteDelete revokes an invite (its link stops working; the record stays) or, with
// ?purge=1, removes the record. Neither touches a device the invite already made.
func (s *Server) adminInviteDelete(w http.ResponseWriter, r *http.Request) {
	inv, ok := s.withInvite(w, r)
	if !ok {
		return
	}
	purge := r.URL.Query().Get("purge") == "1"
	now := time.Now().Unix()
	err := s.st.Write(func(tx *sql.Tx) error {
		if purge {
			if _, err := tx.Exec(`DELETE FROM invites WHERE code=?`, inv.Code); err != nil {
				return err
			}
			return s.audit(tx, "invite:"+inv.Name, "delete", inv.state(now), "")
		}
		if inv.state(now) != "open" {
			return errf(409, "invite %q is %s: nothing to revoke", inv.Name, inv.state(now))
		}
		// The invite was read before this transaction: a phone may have claimed it since.
		res, err := tx.Exec(`UPDATE invites SET revoked_at=? WHERE code=? AND device_id='' AND revoked_at=0 AND expires_at>?`, now, inv.Code, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errf(409, "invite %q is no longer open (a phone has just used it, or it expired): nothing to revoke", inv.Name)
		}
		inv.RevokedAt = now
		return s.audit(tx, "invite:"+inv.Name, "revoke", "open", "revoked")
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	if purge {
		s.unwatchInvite(inv.DeviceID)
		writeJSON(w, 200, map[string]any{"deleted": inv.Name})
		return
	}
	writeJSON(w, 200, s.inviteJSON(s.st.db, inv))
}

// adminInviteReopen makes a used, expired or revoked invite claimable again with the same
// link: the person reinstalled the app, changed phones, or was slow. A device the invite made
// earlier is renamed out of the way ("<name>-old") unless it is gone.
func (s *Server) adminInviteReopen(w http.ResponseWriter, r *http.Request) {
	inv, ok := s.withInvite(w, r)
	if !ok {
		return
	}
	var req struct {
		TTLHours int `json:"ttl_hours"`
	}
	if err := readJSON(r, 64<<10, &req); err != nil {
		writeErr(w, err)
		return
	}
	ttl, err := inviteTTL(req.TTLHours)
	if err != nil {
		writeErr(w, err)
		return
	}
	now := time.Now()
	before := inv.state(now.Unix())
	oldDevice := inv.DeviceID
	err = s.st.Write(func(tx *sql.Tx) error {
		if oldDevice != "" {
			old, err := freeDeviceName(tx, inv.Name+"-old", oldDevice)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE devices SET name=? WHERE id=? AND lower(name)=lower(?)`, old, oldDevice, inv.Name); err != nil {
				return err
			}
		}
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM devices WHERE lower(name)=lower(?)`, inv.Name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errf(409, "a device named %q exists: rename or delete it first", inv.Name)
		}
		inv.DeviceID, inv.ClaimedAt, inv.RevokedAt, inv.Stages = "", 0, 0, "{}"
		inv.ExpiresAt = now.Add(ttl).Unix()
		if _, err := tx.Exec(`UPDATE invites SET device_id='', claimed_at=0, revoked_at=0, stages='{}', expires_at=? WHERE code=?`,
			inv.ExpiresAt, inv.Code); err != nil {
			return err
		}
		return s.audit(tx, "invite:"+inv.Name, "reopen", before, "open")
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.unwatchInvite(oldDevice)
	writeJSON(w, 200, s.inviteJSON(s.st.db, inv))
}

// freeDeviceName returns name, or name with the first free "-2", "-3"… when another device has
// it: commands address devices by name, so two devices must not share one.
func freeDeviceName(tx *sql.Tx, name, exceptID string) (string, error) {
	cand := name
	for n := 2; n < 100; n++ {
		var taken int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM devices WHERE lower(name)=lower(?) AND id<>?`, cand, exceptID).Scan(&taken); err != nil {
			return "", err
		}
		if taken == 0 {
			break
		}
		cand = fmt.Sprintf("%s-%d", name, n)
	}
	return cand, nil
}

// ---------- enrollment ----------

// devicePlatform reads the platform from what a device reports about itself.
func devicePlatform(info string) string {
	m, _ := parseObject(info)
	if p, _ := m["platform"].(string); strings.EqualFold(p, "ios") {
		return "ios"
	}
	if v, _ := m["android_release"].(string); strings.HasPrefix(v, "iOS") || strings.HasPrefix(v, "iPadOS") {
		return "ios"
	}
	return "android"
}

// enrollInvite decides what an enrolling device's invite code means. It returns the invite
// only when this enrollment claims it; result tells the app what became of the code:
// "claimed" (this device holds it, now or from before), "matched" (a new install that sent no
// code, while the one open invite was just fetched from this address), "used" (another device holds it), "expired",
// "revoked", "unknown", "not_needed" (the device is approved already; the invite stays open),
// or "" (no code and no match).
func (s *Server) enrollInvite(tx *sql.Tx, code, deviceID string, known bool, status, ip, platform string, now int64) (*Invite, string, error) {
	result := ""
	if code != "" {
		result = "unknown"
		if inviteCodeRe.MatchString(code) {
			inv, err := scanInvite(tx.QueryRow(`SELECT `+inviteCols+` FROM invites WHERE code=?`, code))
			if err != nil && err != sql.ErrNoRows {
				return nil, "", err
			}
			if err == nil {
				switch st := inv.state(now); {
				case inv.DeviceID == deviceID && known:
					// Presented again by its own device: nothing changes, an administrator's
					// later decision about that device (pending, another profile) stands.
					return nil, "claimed", nil
				case st == "claimed":
					// Also a device the administrator deleted: its invite does not bring it back.
					result = "used"
				case st != "open":
					result = st
				case known && status == "approved":
					return nil, "not_needed", nil
				default:
					return inv, "claimed", nil
				}
			}
		}
	}
	// Matching without a code is for a brand-new install only. A phone that showed a code
	// (used, expired, mistyped) or one the server already knows must not take over an invite
	// just because it shares an address with the person the invite is for.
	if s.cfg.Public.NoAutoMatch || code != "" || known {
		return nil, result, nil
	}
	rows, err := tx.Query(`SELECT `+inviteCols+` FROM invites WHERE device_id='' AND revoked_at=0 AND expires_at>? AND platform=? LIMIT 2`, now, platform)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var open []*Invite
	for rows.Next() {
		inv, err := scanInvite(rows)
		if err != nil {
			return nil, "", err
		}
		open = append(open, inv)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	if len(open) != 1 || open[0].LastIP == "" || open[0].LastIP != ip {
		return nil, result, nil
	}
	fetched := open[0].stageMap()["downloaded"]
	if fetched == 0 || now-fetched > int64(inviteMatchWindow/time.Second) {
		return nil, result, nil
	}
	return open[0], "matched", nil
}

// claimInvite binds an invite to the device that just enrolled with it.
func (s *Server) claimInvite(tx *sql.Tx, inv *Invite, deviceID string, now int64) error {
	st := inv.stageMap()
	st["enrolled"] = now
	b, _ := json.Marshal(st)
	inv.DeviceID, inv.ClaimedAt, inv.Stages = deviceID, now, string(b)
	if _, err := tx.Exec(`UPDATE invites SET device_id=?, claimed_at=?, stages=? WHERE code=?`, deviceID, now, inv.Stages, inv.Code); err != nil {
		return err
	}
	return s.audit(tx, "invite:"+inv.Name, "claim", "", deviceID)
}

// ---------- progress ----------

// reachStages records the stages an invite reached for the first time and returns those.
func (s *Server) reachStages(tx *sql.Tx, code string, stages []string, now int64) (*Invite, []string, error) {
	if len(stages) == 0 {
		return nil, nil, nil
	}
	inv, err := scanInvite(tx.QueryRow(`SELECT `+inviteCols+` FROM invites WHERE code=?`, code))
	if err == sql.ErrNoRows {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	st := inv.stageMap()
	var reached []string
	for _, name := range stages {
		if st[name] == 0 {
			st[name] = now
			reached = append(reached, name)
		}
	}
	if len(reached) == 0 {
		return inv, nil, nil
	}
	b, _ := json.Marshal(st)
	inv.Stages = string(b)
	_, err = tx.Exec(`UPDATE invites SET stages=? WHERE code=?`, inv.Stages, code)
	return inv, reached, err
}

// The devices whose invite has not reached its last stage; a sync from any other device costs
// no invite query.
func (s *Server) loadInviteWatch() {
	if s.st == nil {
		return
	}
	rows, err := s.st.db.Query(`SELECT device_id, code FROM invites WHERE device_id<>'' AND claimed_at>? AND json_extract(stages, '$.vpn_on') IS NULL`,
		time.Now().Add(-30*24*time.Hour).Unix())
	if err != nil {
		log.Printf("invites: %v", err)
		return
	}
	defer rows.Close()
	s.inviteMu.Lock()
	defer s.inviteMu.Unlock()
	for rows.Next() {
		var dev, code string
		if rows.Scan(&dev, &code) == nil {
			s.inviteWatch[dev] = code
		}
	}
}

func (s *Server) watchInvite(deviceID, code string) {
	s.inviteMu.Lock()
	s.inviteWatch[deviceID] = code
	s.inviteMu.Unlock()
}

func (s *Server) unwatchInvite(deviceID string) {
	if deviceID == "" {
		return
	}
	s.inviteMu.Lock()
	delete(s.inviteWatch, deviceID)
	s.inviteMu.Unlock()
}

func (s *Server) watchedInvite(deviceID string) string {
	s.inviteMu.Lock()
	defer s.inviteMu.Unlock()
	return s.inviteWatch[deviceID]
}

// inviteProgress tells the administrator in Telegram how far a person got, so that nobody has
// to ask "did it work?". detail is what is known about the phone at that stage.
func (s *Server) inviteProgress(inv *Invite, reached []string, detail string) {
	if inv == nil || s.cfg.Alerts.InvitesOff {
		return
	}
	for _, stage := range reached {
		var text string
		switch stage {
		case "opened":
			text = fmt.Sprintf("🔗 %s: opened the invite link", inv.Name)
		case "downloaded":
			text = fmt.Sprintf("⬇️ %s: downloaded the app", inv.Name)
		case "enrolled":
			text = fmt.Sprintf("📲 %s: the app is installed and got its settings", inv.Name)
		case "vpn_on":
			text = fmt.Sprintf("✅ %s: VPN is on, setup finished", inv.Name)
			if start := inv.stageMap()["opened"]; start > 0 {
				if took := time.Since(time.Unix(start, 0)).Round(time.Minute); took < 48*time.Hour {
					text += fmt.Sprintf(" (%s after opening the link)", strings.TrimSuffix(took.String(), "0s"))
				}
			}
		default:
			continue
		}
		if detail != "" {
			text += "\n" + detail
		}
		s.alerts.tell(text)
	}
}
