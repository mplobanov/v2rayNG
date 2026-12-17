package main

import (
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// The browser-facing side of invites: a second listener with a certificate browsers trust
// (the device API's certificate is self-signed and pinned by the apps, so a browser refuses
// it). It serves three things per invite and nothing else:
//
//	GET /i/{code}          the page that walks the person through installing
//	GET /i/{code}/app.apk  the app, carrying the code (apk.go)
//	GET /i/{code}/status   how far the invite got; the page polls it
//
// The code in the path is the only credential. It is useless once a phone has claimed the
// invite: the APK is no longer served and the page shows only progress.

type PublicConfig struct {
	// Listen address, e.g. ":8444". Empty: no invite links.
	Listen string `json:"listen"`
	// Certificate and key a browser trusts (Let's Encrypt). The files are read again when
	// they change, so a renewal needs no restart. Empty: plain HTTP, for tests or behind a
	// proxy that terminates TLS.
	Cert string `json:"cert"`
	Key  string `json:"key"`
	// What links start with: "https://name:port".
	BaseURL string `json:"base_url"`
	// The Android app: package, the name under its icon, the scheme of its invite link.
	AndroidPackage string `json:"android_package"`
	AppName        string `json:"app_name"`
	AppScheme      string `json:"app_scheme"`
	// The name of the downloaded file.
	APKFileName string `json:"apk_file_name"`
	// Shown under "something does not work?", e.g. "Напишите мне в Telegram".
	Contact string `json:"contact"`
	// A phone that enrolls without a code is matched to the one open invite when that
	// invite's app was just downloaded from the same address; true turns that off.
	NoAutoMatch bool `json:"no_auto_match"`
}

func (c *PublicConfig) defaults() {
	if c.AndroidPackage == "" {
		c.AndroidPackage = "com.v2ray.ang.family"
	}
	if c.AppName == "" {
		c.AppName = "v2rayNG Family"
	}
	if c.AppScheme == "" {
		c.AppScheme = "familyvpn"
	}
	if c.APKFileName == "" {
		c.APKFileName = "FamilyVPN.apk"
	}
}

//go:embed invite.html
var invitePageSrc string

var invitePage = template.Must(template.New("invite").Parse(invitePageSrc))

func (s *Server) PublicHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /i/{code}", s.publicPage)
	m.HandleFunc("GET /i/{code}/app.apk", s.publicAPK)
	m.HandleFunc("GET /i/{code}/status", s.publicStatus)
	m.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "User-agent: *\nDisallow: /\n")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.publicRL.allow(rateKey(clientIP(r))) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		h := w.Header()
		h.Set("X-Robots-Tag", "noindex, nofollow")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		m.ServeHTTP(w, r)
	})
}

// previewBot recognises the fetch a messenger makes to draw a link preview when the
// administrator pastes the link into a chat. It is not the invited person opening the link.
func previewBot(ua string) bool {
	ua = strings.ToLower(ua)
	if ua == "" {
		return true
	}
	for _, m := range []string{"bot", "crawler", "spider", "preview", "whatsapp", "facebookexternalhit", "curl/", "wget/", "python", "go-http-client", "okhttp"} {
		if strings.Contains(ua, m) {
			return true
		}
	}
	return false
}

type browser struct {
	Android bool
	IOS     bool
	WebView bool // an app's built-in browser: downloads often go nowhere
	Samsung bool
}

func parseBrowser(ua string) browser {
	return browser{
		Android: strings.Contains(ua, "Android"),
		IOS:     strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPad") || strings.Contains(ua, "iPod"),
		WebView: strings.Contains(ua, "; wv)"),
		Samsung: strings.Contains(ua, "SamsungBrowser") || strings.Contains(ua, "SM-") || strings.Contains(ua, "SAMSUNG"),
	}
}

func (b browser) describe() string {
	switch {
	case b.Android && b.WebView:
		return "an app's built-in browser on Android"
	case b.Android && b.Samsung:
		return "a Samsung phone"
	case b.Android:
		return "an Android phone"
	case b.IOS:
		return "an iPhone or iPad, not an Android phone"
	}
	return "a computer, not a phone"
}

func pageLang(r *http.Request) string {
	if l := r.URL.Query().Get("lang"); l == "ru" || l == "en" {
		return l
	}
	al := strings.ToLower(r.Header.Get("Accept-Language"))
	// Russian unless the browser prefers something else and does not list Russian at all:
	// the family reads Russian, and phones bought abroad often come set to English.
	if al == "" || strings.Contains(al, "ru") || strings.Contains(al, "uk") || strings.Contains(al, "be") {
		return "ru"
	}
	return "en"
}

type invitePageData struct {
	Lang       string
	T          map[string]string
	View       string // install, progress, wrong_device, closed, notfound, unavailable
	Greeting   string
	AppName    string
	Contact    string
	Code       string
	PageURL    string
	APKURL     string
	StatusURL  string
	OpenAppURL template.URL
	ChromeURL  template.URL
	Browser    browser
	NoApp      bool
	Version    string
	SizeMB     string
	Nonce      string
	Stages     map[string]bool
	Done       bool
}

func (s *Server) renderInvitePage(w http.ResponseWriter, code int, d *invitePageData) {
	nonce := make([]byte, 16)
	rand.Read(nonce)
	d.Nonce = base64.RawStdEncoding.EncodeToString(nonce)
	d.T = inviteStrings[d.Lang]
	if d.AppName == "" {
		d.AppName = s.cfg.Public.AppName
	}
	d.Contact = s.cfg.Public.Contact
	if d.Stages == nil {
		d.Stages = map[string]bool{}
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; style-src 'nonce-%s'; script-src 'nonce-%s'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", d.Nonce, d.Nonce))
	w.WriteHeader(code)
	if err := invitePage.Execute(w, d); err != nil {
		log.Printf("invite page: %v", err)
	}
}

// publicInvite loads the invite a public request names; it answers the request itself when
// there is none.
func (s *Server) publicInvite(w http.ResponseWriter, r *http.Request) (*Invite, bool) {
	code := r.PathValue("code")
	var inv *Invite
	err := sql.ErrNoRows
	if inviteCodeRe.MatchString(code) {
		inv, err = scanInvite(s.st.db.QueryRow(`SELECT `+inviteCols+` FROM invites WHERE code=?`, code))
	}
	if err == nil {
		return inv, true
	}
	if err != sql.ErrNoRows {
		log.Printf("invite lookup: %v", err)
		http.Error(w, "server error", http.StatusInternalServerError)
		return nil, false
	}
	// Codes cannot be guessed (100 random bits); the limit keeps the attempt cheap for us.
	if !s.badCodeRL.allow(rateKey(clientIP(r))) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return nil, false
	}
	// The same bare answer as any other path: a stranger probing the port must not learn from
	// a styled page what this server hands out or who runs it.
	http.NotFound(w, r)
	return nil, false
}

// touchInvite records a real visit: where from, with what, and the stage it reached.
func (s *Server) touchInvite(inv *Invite, r *http.Request, stage string) {
	ua := r.UserAgent()
	if len(ua) > 300 {
		ua = ua[:300]
	}
	ip := clientIP(r)
	var reached []string
	var cur *Invite
	err := s.st.Write(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE invites SET last_ip=?, last_ua=? WHERE code=?`, ip, ua, inv.Code); err != nil {
			return err
		}
		var err error
		cur, reached, err = s.reachStages(tx, inv.Code, []string{stage}, time.Now().Unix())
		return err
	})
	if err != nil {
		log.Printf("invite %s: %v", inv.Name, err)
		return
	}
	if len(reached) > 0 {
		go s.ipc.lookup(ip)
		detail := "from " + parseBrowser(ua).describe()
		if isp := s.ipc.shortName(ip); isp != "" {
			detail += ", " + isp
		}
		s.inviteProgress(cur, reached, detail)
	}
}

func (s *Server) publicPage(w http.ResponseWriter, r *http.Request) {
	inv, ok := s.publicInvite(w, r)
	if !ok {
		return
	}
	now := time.Now().Unix()
	b := parseBrowser(r.UserAgent())
	base := "/i/" + inv.Code
	pageURL := s.inviteURL(inv.Code)
	if pageURL == "" {
		pageURL = "https://" + r.Host + base
	}
	d := &invitePageData{
		Lang:      pageLang(r),
		Greeting:  inv.Greeting,
		Code:      inv.Code,
		PageURL:   pageURL,
		APKURL:    base + "/app.apk",
		StatusURL: base + "/status",
		Browser:   b,
		NoApp:     r.URL.Query().Get("noapp") == "1",
		Stages:    map[string]bool{},
	}
	for k, ts := range inv.stageMap() {
		d.Stages[k] = ts > 0
	}
	d.Done = d.Stages["vpn_on"]
	// The button that opens the installed app with this invite. The package is named, so no
	// other app can take the link; without the fallback Chrome would open Google Play when
	// the app is not installed yet.
	d.OpenAppURL = template.URL(fmt.Sprintf("intent://invite/%s#Intent;scheme=%s;package=%s;S.browser_fallback_url=%s;end",
		inv.Code, s.cfg.Public.AppScheme, s.cfg.Public.AndroidPackage, url.QueryEscape(pageURL+"?noapp=1")))
	if u, err := url.Parse(pageURL); err == nil {
		d.ChromeURL = template.URL(fmt.Sprintf("intent://%s%s#Intent;scheme=%s;package=com.android.chrome;end", u.Host, u.Path, u.Scheme))
	}

	status := http.StatusOK
	switch inv.state(now) {
	case "claimed":
		d.View = "progress"
	case "revoked", "expired":
		d.View, status = "closed", http.StatusGone
	default:
		a, err := s.inviteAPK(s.st.db, inv)
		switch {
		case err != nil:
			d.View, status = "unavailable", http.StatusServiceUnavailable
			log.Printf("invite %s: no APK to serve: %v", inv.Name, err)
		case !b.Android:
			d.View = "wrong_device"
		default:
			d.View = "install"
			d.Version = a.VersionName
			d.SizeMB = fmt.Sprintf("%.0f", float64(a.Size)/(1<<20))
		}
	}
	if !previewBot(r.UserAgent()) && r.Method == http.MethodGet {
		switch d.View {
		case "install", "wrong_device":
			s.touchInvite(inv, r, "opened")
			d.Stages["opened"] = true
		case "closed":
			// Anyone who still has the old link can open it as often as they like.
			s.alerts.tellOnce("dead-link|"+inv.Code+"|"+inv.state(now),
				fmt.Sprintf("⚠️ %s: opened the invite link, but it is %s (ngctl invite reopen %s)", inv.Name, inv.state(now), inv.Name))
		}
	}
	s.renderInvitePage(w, status, d)
}

func (s *Server) publicStatus(w http.ResponseWriter, r *http.Request) {
	inv, ok := s.publicInvite(w, r)
	if !ok {
		return
	}
	stages := map[string]bool{}
	for k, ts := range inv.stageMap() {
		stages[k] = ts > 0
	}
	writeJSON(w, 200, map[string]any{"state": inv.state(time.Now().Unix()), "stages": stages})
}

func (s *Server) publicAPK(w http.ResponseWriter, r *http.Request) {
	inv, ok := s.publicInvite(w, r)
	if !ok {
		return
	}
	if st := inv.state(time.Now().Unix()); st != "open" {
		// A copy served now would carry a code that no longer does anything.
		http.Error(w, "this link is "+st, http.StatusGone)
		return
	}
	a, err := s.inviteAPK(s.st.db, inv)
	if err != nil {
		http.Error(w, "the app is not available", http.StatusServiceUnavailable)
		return
	}
	f, layout, err := s.apks.open(a.VersionCode)
	if err != nil {
		log.Printf("invite %s: APK %d: %v", inv.Name, a.VersionCode, err)
		http.Error(w, "the app is not available", http.StatusServiceUnavailable)
		return
	}
	defer f.Close()
	release, ok := s.apkSlot(inv.Code)
	if !ok {
		w.Header().Set("Retry-After", "30")
		http.Error(w, "busy, try again in a minute", http.StatusTooManyRequests)
		return
	}
	defer release()
	// "Downloaded" means the end of the file arrived: not a probe of a few bytes, not a
	// download the person cancelled.
	if serveAPK(w, r, layout.personalised(f, inv.Code), a, s.cfg.Public.APKFileName) && r.Method == http.MethodGet && !previewBot(r.UserAgent()) {
		s.touchInvite(inv, r, "downloaded")
	}
}

// A download holds a connection and a file for as long as a slow phone needs. These bound how
// many run at once on a server that mainly does something else: overall, and for one invite
// (a browser fetches a large file over a few connections).
const (
	apkStreamsMax     = 24
	apkStreamsPerCode = 6
)

// apkSlot reserves one download of an invite's APK; the caller releases it.
func (s *Server) apkSlot(code string) (release func(), ok bool) {
	s.apkMu.Lock()
	defer s.apkMu.Unlock()
	if s.apkTotal >= apkStreamsMax || s.apkByCode[code] >= apkStreamsPerCode {
		return nil, false
	}
	s.apkTotal++
	s.apkByCode[code]++
	return func() {
		s.apkMu.Lock()
		defer s.apkMu.Unlock()
		s.apkTotal--
		if s.apkByCode[code]--; s.apkByCode[code] <= 0 {
			delete(s.apkByCode, code)
		}
	}, true
}

// rateKey is what a client is counted under: its address, or its /64 for IPv6, where one
// subscriber owns the whole prefix.
func rateKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Is4() || a.Is4In6() {
		return ip
	}
	p, err := a.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

// ---------- certificate that follows its files ----------

// certReloader serves a certificate from files and reads them again when they change:
// Let's Encrypt certificates are renewed in place every few days or weeks.
type certReloader struct {
	certPath, keyPath string

	mu      sync.Mutex
	cert    *tls.Certificate
	mod     time.Time
	checked time.Time
}

func newCertReloader(certPath, keyPath string) (*certReloader, error) {
	c := &certReloader{certPath: certPath, keyPath: keyPath}
	if err := c.load(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *certReloader) load() error {
	st, err := os.Stat(c.certPath)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(c.certPath, c.keyPath)
	if err != nil {
		return err
	}
	c.cert, c.mod = &cert, st.ModTime()
	return nil
}

func (c *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.checked) > time.Minute {
		c.checked = time.Now()
		if st, err := os.Stat(c.certPath); err == nil && !st.ModTime().Equal(c.mod) {
			// A renewal writes the certificate and the key one after the other; a pair read
			// in between does not match, fails to load, and is tried again a minute later.
			if err := c.load(); err != nil {
				log.Printf("public certificate not reloaded: %v", err)
			} else {
				log.Printf("public certificate reloaded")
			}
		}
	}
	return c.cert, nil
}

// publicServer builds the invite listener; nil when the config has none.
func (s *Server) publicServer() (*http.Server, error) {
	p := s.cfg.Public
	if p.Listen == "" {
		return nil, nil
	}
	if p.BaseURL == "" {
		return nil, errors.New("public.base_url is required with public.listen: links and the page are built from it")
	}
	hs := &http.Server{
		Addr:              p.Listen,
		Handler:           s.PublicHandler(),
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(&tlsNoiseFilter{}, "", 0),
	}
	if p.Cert != "" {
		cr, err := newCertReloader(p.Cert, p.Key)
		if err != nil {
			return nil, fmt.Errorf("public tls: %w", err)
		}
		hs.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cr.GetCertificate}
	}
	return hs, nil
}
