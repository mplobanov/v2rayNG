package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ttlHours reads "7d", "36h" or a bare number of hours.
func ttlHours(s string) int {
	if s == "" {
		return 0
	}
	mult := 1
	switch {
	case strings.HasSuffix(s, "d"):
		mult, s = 24, strings.TrimSuffix(s, "d")
	case strings.HasSuffix(s, "h"):
		s = strings.TrimSuffix(s, "h")
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		die("--ttl: a number of hours or days, e.g. 48h or 7d")
	}
	return n * mult
}

func inviteCmd(c cfg, f flags) {
	short := 30 * time.Second
	op := f.arg(0, "create|show|revoke|reopen|delete")
	ref := func() string { return "/v1/admin/invites/" + esc(f.arg(1, "invite (name or code)")) }
	switch op {
	case "create":
		body := map[string]any{"name": f.arg(1, "device name")}
		for _, k := range []string{"greeting", "profile", "note", "platform"} {
			if v := f.get(k); v != "" {
				body[k] = v
			}
		}
		if v := f.get("overrides"); v != "" {
			body["overrides"] = json.RawMessage(readDoc(v))
		}
		if h := ttlHours(f.get("ttl")); h > 0 {
			body["ttl_hours"] = h
		}
		printJSON(call(c, "POST", "/v1/admin/invites", body, short))
	case "show":
		printJSON(call(c, "GET", ref(), nil, short))
	case "revoke":
		printJSON(call(c, "DELETE", ref(), nil, short))
	case "delete":
		printJSON(call(c, "DELETE", ref()+"?purge=1", nil, short))
	case "reopen":
		body := map[string]any{}
		if h := ttlHours(f.get("ttl")); h > 0 {
			body["ttl_hours"] = h
		}
		printJSON(call(c, "POST", ref()+"/reopen", body, short))
	default:
		die("invite create <name> ... | show|revoke|reopen|delete <invite>")
	}
}

var badgingRe = regexp.MustCompile(`package: name='([^']*)' versionCode='(\d+)' versionName='([^']*)'`)

// findAapt2 looks on PATH and in the Android SDK's newest build-tools.
func findAapt2() string {
	if p, err := exec.LookPath("aapt2"); err == nil {
		return p
	}
	home, _ := os.UserHomeDir()
	for _, sdk := range []string{os.Getenv("ANDROID_HOME"), os.Getenv("ANDROID_SDK_ROOT"), filepath.Join(home, "Library", "Android", "sdk"), filepath.Join(home, "Android", "Sdk")} {
		if sdk == "" {
			continue
		}
		found, _ := filepath.Glob(filepath.Join(sdk, "build-tools", "*", "aapt2"))
		if len(found) > 0 {
			sort.Strings(found)
			return found[len(found)-1]
		}
	}
	return ""
}

// apkVersion reads the package name, version code and version name from an APK.
func apkVersion(path string) (pkg string, code int64, name string, err error) {
	aapt2 := findAapt2()
	if aapt2 == "" {
		return "", 0, "", fmt.Errorf("aapt2 not found (Android SDK build-tools)")
	}
	out, err := exec.Command(aapt2, "dump", "badging", path).Output()
	if err != nil {
		return "", 0, "", fmt.Errorf("aapt2 dump badging: %v", err)
	}
	m := badgingRe.FindSubmatch(out)
	if m == nil {
		return "", 0, "", fmt.Errorf("aapt2 printed no package line")
	}
	code, _ = strconv.ParseInt(string(m[2]), 10, 64)
	return string(m[1]), code, string(m[3]), nil
}

func apkCmd(c cfg, f flags) {
	short := 30 * time.Second
	switch op := f.arg(0, "publish|delete|announce"); op {
	case "publish":
		path := f.arg(1, "APK file")
		b, err := os.ReadFile(path)
		if err != nil {
			die("%v", err)
		}
		var code int64
		name := f.get("version-name")
		if v := f.get("version-code"); v != "" {
			code, _ = strconv.ParseInt(v, 10, 64)
		}
		if code == 0 || name == "" {
			pkg, c2, n2, err := apkVersion(path)
			if err != nil {
				die("%v; pass --version-code N --version-name S", err)
			}
			if code == 0 {
				code = c2
			}
			if name == "" {
				name = n2
			}
			fmt.Fprintf(os.Stderr, "%s: %s %s (version code %d), %.1f MB\n", filepath.Base(path), pkg, name, code, float64(len(b))/(1<<20))
		}
		if code <= 0 {
			die("--version-code must be a positive number")
		}
		sum := sha256.Sum256(b)
		q := url.Values{"version_name": {name}, "sha256": {hex.EncodeToString(sum[:])}}
		if n := f.get("note"); n != "" {
			q.Set("note", n)
		}
		printJSON(upload(c, fmt.Sprintf("/v1/admin/apks/%d?%s", code, q.Encode()), b))
	case "delete":
		printJSON(call(c, "DELETE", "/v1/admin/apks/"+esc(f.arg(1, "version code")), nil, short))
	case "announce":
		// The version installed apps update to: for a whole profile, or for one device first.
		what := f.arg(1, "version code, or off")
		var upd any // null removes the key (JSON merge patch)
		if what != "off" {
			code, err := strconv.ParseInt(what, 10, 64)
			if err != nil || code <= 0 {
				die("announce <version code>|off")
			}
			var known []struct {
				VersionCode int64 `json:"version_code"`
			}
			json.Unmarshal(call(c, "GET", "/v1/admin/apks", nil, short), &known)
			found := false
			for _, k := range known {
				found = found || k.VersionCode == code
			}
			if !found {
				die("no APK with version code %d on the server (ngctl apks)", code)
			}
			// The mode is stated every time: one left over from an earlier announcement
			// ("prompt" for a trial) must not quietly apply to this one.
			mode := f.get("mode")
			if mode == "" {
				mode = "auto"
			}
			if mode != "auto" && mode != "prompt" && mode != "off" {
				die("--mode auto|prompt|off")
			}
			upd = map[string]any{"version_code": code, "mode": mode}
		}
		patch := map[string]any{"telemetry": map[string]any{"android_update": upd}}
		switch {
		case f.get("profile") != "" && f.get("device") == "":
			printJSON(call(c, "PATCH", "/v1/admin/profiles/"+esc(f.get("profile")), patch, short))
		case f.get("device") != "" && f.get("profile") == "":
			printJSON(call(c, "PATCH", "/v1/admin/devices/"+esc(f.get("device"))+"/overrides", patch, short))
		default:
			die("apk announce <version code>|off --profile P | --device D [--mode auto|prompt|off]")
		}
	default:
		die("apk publish <file.apk> | delete <version code> | announce <version code>|off --profile P|--device D")
	}
}

// upload sends a file as the request body.
func upload(c cfg, path string, b []byte) []byte {
	req, err := http.NewRequest("PUT", c.URL+path, bytes.NewReader(b))
	if err != nil {
		die("%v", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/vnd.android.package-archive")
	resp, err := client(c, 20*time.Minute).Do(req)
	if err != nil {
		die("PUT %s: %v", path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		die("PUT %s: HTTP %d %s", path, resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out
}
