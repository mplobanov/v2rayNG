package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// The app's APK files, kept on the server for two uses: a person installing from an invite
// link (the copy they download carries their invite code), and installed apps updating
// themselves (GET /v1/apk/{version_code}, the file as uploaded).
//
// Carrying the code needs no re-signing. A signed APK is
//
//	zip entries | APK Signing Block | central directory | end of central directory
//
// and the signing block is a list of (id, value) pairs. APK Signature Scheme v2/v3 protects the
// three zip sections and the signer pairs it knows; a pair with another id is ignored by the
// verifier (source.android.com, "APK Signature Scheme v2"). Android Studio's own tooling
// appends pairs the same way. The new pair takes its room from the padding pair, which exists
// to keep the block a multiple of 4096 bytes, so the file normally keeps its size and every
// offset.

const (
	apkSigBlockMagic = "APK Sig Block 42"
	apkPaddingID     = 0x42726577
	// apkInviteID is the id of the pair holding an invite code ("FMLY"). The app reads it from
	// its own installed APK (MgmtInvite.kt).
	apkInviteID = 0x464d4c59

	apkMaxSize      = 400 << 20
	apkMaxSigBlock  = 8 << 20
	apkMaxTail      = 32 << 20
	apkMimeType     = "application/vnd.android.package-archive"
	apkEOCDMinSize  = 22
	apkEOCDMaxScan  = apkEOCDMinSize + 0xffff
	apkBlockAlign   = 4096
	apkPairOverhead = 12 // uint64 length + uint32 id
)

type apkPair struct {
	ID    uint32
	Value []byte
}

// apkLayout is what personalising needs from a signed APK.
type apkLayout struct {
	Size     int64
	SigStart int64 // offset of the signing block's first byte
	CDOffset int64 // offset of the central directory = end of the signing block
	Pairs    []apkPair
	Tail     []byte // central directory and end record, CDOffset..Size
	eocd     int    // index of the end record inside Tail
}

func readAPKLayout(r io.ReaderAt, size int64) (*apkLayout, error) {
	if size < apkEOCDMinSize || size > apkMaxSize {
		return nil, fmt.Errorf("not an APK: %d bytes", size)
	}
	scan := int64(apkEOCDMaxScan)
	if scan > size {
		scan = size
	}
	end := make([]byte, scan)
	if _, err := r.ReadAt(end, size-scan); err != nil {
		return nil, err
	}
	eocd := -1
	for i := len(end) - apkEOCDMinSize; i >= 0; i-- {
		if binary.LittleEndian.Uint32(end[i:]) == 0x06054b50 &&
			int(binary.LittleEndian.Uint16(end[i+20:]))+i+apkEOCDMinSize == len(end) {
			eocd = i
			break
		}
	}
	if eocd < 0 {
		return nil, errors.New("not an APK: no zip end record")
	}
	eocdPos := size - scan + int64(eocd)
	cdSize := int64(binary.LittleEndian.Uint32(end[eocd+12:]))
	cdOffset := int64(binary.LittleEndian.Uint32(end[eocd+16:]))
	if cdOffset+cdSize != eocdPos {
		return nil, errors.New("unsupported APK: the central directory does not end at the end record (zip64?)")
	}
	if cdOffset < 32 || size-cdOffset > apkMaxTail {
		return nil, errors.New("unsupported APK: central directory out of range")
	}
	foot := make([]byte, 24)
	if _, err := r.ReadAt(foot, cdOffset-24); err != nil {
		return nil, err
	}
	if string(foot[8:]) != apkSigBlockMagic {
		return nil, errors.New("the APK has no APK Signing Block (signed with v1 only?)")
	}
	blockSize := int64(binary.LittleEndian.Uint64(foot))
	if blockSize < 24 || blockSize > apkMaxSigBlock || blockSize+8 > cdOffset {
		return nil, errors.New("bad APK Signing Block size")
	}
	sigStart := cdOffset - blockSize - 8
	block := make([]byte, blockSize+8)
	if _, err := r.ReadAt(block, sigStart); err != nil {
		return nil, err
	}
	if int64(binary.LittleEndian.Uint64(block)) != blockSize {
		return nil, errors.New("bad APK Signing Block: size fields differ")
	}
	var pairs []apkPair
	hasSigner := false
	for pos, stop := int64(8), blockSize+8-24; pos < stop; {
		if pos+apkPairOverhead > stop {
			return nil, errors.New("bad APK Signing Block: truncated pair")
		}
		n := int64(binary.LittleEndian.Uint64(block[pos:]))
		if n < 4 || n > stop-pos-8 {
			return nil, errors.New("bad APK Signing Block: pair length")
		}
		id := binary.LittleEndian.Uint32(block[pos+8:])
		pairs = append(pairs, apkPair{ID: id, Value: append([]byte(nil), block[pos+12:pos+8+n]...)})
		if id == 0x7109871a || id == 0xf05368c0 || id == 0x1b93ad61 {
			hasSigner = true
		}
		pos += 8 + n
	}
	if !hasSigner {
		return nil, errors.New("the APK Signing Block has no v2/v3 signer")
	}
	tail := make([]byte, size-cdOffset)
	if _, err := r.ReadAt(tail, cdOffset); err != nil {
		return nil, err
	}
	return &apkLayout{Size: size, SigStart: sigStart, CDOffset: cdOffset, Pairs: pairs, Tail: tail,
		eocd: int(eocdPos - cdOffset)}, nil
}

func buildAPKSigBlock(pairs []apkPair) []byte {
	n := 24
	for _, p := range pairs {
		n += apkPairOverhead + len(p.Value)
	}
	b := make([]byte, 0, n+8)
	b = binary.LittleEndian.AppendUint64(b, uint64(n))
	for _, p := range pairs {
		b = binary.LittleEndian.AppendUint64(b, uint64(len(p.Value)+4))
		b = binary.LittleEndian.AppendUint32(b, p.ID)
		b = append(b, p.Value...)
	}
	b = binary.LittleEndian.AppendUint64(b, uint64(n))
	return append(b, apkSigBlockMagic...)
}

// withInvite returns the signing block and the tail of a copy of the APK that carries value.
func (l *apkLayout) withInvite(value string) (block, tail []byte) {
	// What the block grows by: the new pair, less a pair it replaces.
	grow := apkPairOverhead + len(value)
	for _, p := range l.Pairs {
		if p.ID == apkInviteID {
			grow -= apkPairOverhead + len(p.Value)
		}
	}
	pairs := []apkPair{{ID: apkInviteID, Value: []byte(value)}}
	fitted := false
	for _, p := range l.Pairs {
		switch {
		case p.ID == apkInviteID:
			continue
		case p.ID == apkPaddingID && !fitted && len(p.Value) >= grow:
			// The padding gives up exactly that much, so the block keeps its size.
			p.Value = make([]byte, len(p.Value)-grow)
			fitted = true
		case p.ID == apkPaddingID:
			continue
		}
		pairs = append(pairs, p)
	}
	if !fitted {
		// No padding to take from: pad the grown block to the next multiple of 4096 again.
		size := len(buildAPKSigBlock(pairs)) + apkPairOverhead
		pairs = append(pairs, apkPair{ID: apkPaddingID, Value: make([]byte, (apkBlockAlign-size%apkBlockAlign)%apkBlockAlign)})
	}
	block = buildAPKSigBlock(pairs)
	tail = l.Tail
	if delta := int64(len(block)) - (l.CDOffset - l.SigStart); delta != 0 {
		tail = append([]byte(nil), l.Tail...)
		binary.LittleEndian.PutUint32(tail[l.eocd+16:], uint32(l.CDOffset+delta))
	}
	return block, tail
}

// invitePair returns the invite code a personalised APK carries.
func (l *apkLayout) invitePair() (string, bool) {
	for _, p := range l.Pairs {
		if p.ID == apkInviteID {
			return string(p.Value), true
		}
	}
	return "", false
}

// personalised returns the APK with value in its signing block, without copying the file.
func (l *apkLayout) personalised(file io.ReaderAt, value string) *io.SectionReader {
	block, tail := l.withInvite(value)
	m := &multiReaderAt{parts: []partAt{
		{r: file, n: l.SigStart},
		{r: bytes.NewReader(block), n: int64(len(block))},
		{r: bytes.NewReader(tail), n: int64(len(tail))},
	}}
	for _, p := range m.parts {
		m.size += p.n
	}
	return io.NewSectionReader(m, 0, m.size)
}

type partAt struct {
	r io.ReaderAt
	n int64
}

// multiReaderAt presents consecutive parts as one file.
type multiReaderAt struct {
	parts []partAt
	size  int64
}

func (m *multiReaderAt) ReadAt(p []byte, off int64) (int, error) {
	read := 0
	for _, part := range m.parts {
		if off >= part.n {
			off -= part.n
			continue
		}
		if len(p) == 0 {
			break
		}
		want := int64(len(p))
		if want > part.n-off {
			want = part.n - off
		}
		n, err := part.r.ReadAt(p[:want], off)
		read += n
		if int64(n) < want {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return read, err
		}
		p = p[n:]
		off = 0
	}
	if len(p) > 0 {
		return read, io.EOF
	}
	return read, nil
}

// ---------- store ----------

type apkInfo struct {
	VersionCode int64  `json:"version_code"`
	VersionName string `json:"version_name"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	UploadedAt  int64  `json:"uploaded_ts"`
	Note        string `json:"note,omitempty"`
}

type apkStore struct {
	dir string
	mu  sync.Mutex
	// Parsed layouts by version code, each good for the file it was read from only.
	layouts map[int64]cachedLayout
	// The apks table, kept in memory: every device sync asks whether the announced version
	// exists.
	meta map[int64]*apkInfo
}

// cachedLayout remembers which file a layout describes: a version code can be published again.
type cachedLayout struct {
	l    *apkLayout
	size int64
	mod  time.Time
}

func newAPKStore(dir string, st *Store) *apkStore {
	a := &apkStore{dir: dir, layouts: map[int64]cachedLayout{}, meta: map[int64]*apkInfo{}}
	if st == nil {
		return a
	}
	rows, err := st.db.Query(`SELECT ` + apkCols + ` FROM apks`)
	if err != nil {
		log.Printf("apks: %v", err)
		return a
	}
	defer rows.Close()
	for rows.Next() {
		if info, err := scanAPK(rows); err == nil {
			a.meta[info.VersionCode] = info
		}
	}
	return a
}

// info returns a published APK's record, nil when there is none.
func (a *apkStore) info(versionCode int64) *apkInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.meta[versionCode]
}

// set records that a version's file was replaced (info) or deleted (nil).
func (a *apkStore) set(versionCode int64, info *apkInfo) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.layouts, versionCode)
	if info == nil {
		delete(a.meta, versionCode)
		return
	}
	a.meta[versionCode] = info
}

func (a *apkStore) path(versionCode int64) string {
	return filepath.Join(a.dir, strconv.FormatInt(versionCode, 10)+".apk")
}

// open returns the stored file and its layout. The caller closes the file.
func (a *apkStore) open(versionCode int64) (*os.File, *apkLayout, error) {
	f, err := os.Open(a.path(versionCode))
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	a.mu.Lock()
	c, ok := a.layouts[versionCode]
	a.mu.Unlock()
	if ok && c.size == st.Size() && c.mod.Equal(st.ModTime()) {
		return f, c.l, nil
	}
	// Read from the file that is open here, so the layout always fits the bytes served.
	l, err := readAPKLayout(f, st.Size())
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	a.mu.Lock()
	a.layouts[versionCode] = cachedLayout{l: l, size: st.Size(), mod: st.ModTime()}
	a.mu.Unlock()
	return f, l, nil
}

const apkCols = `version_code, version_name, sha256, size, uploaded_at, note`

func scanAPK(r interface{ Scan(...any) error }) (*apkInfo, error) {
	a := &apkInfo{}
	err := r.Scan(&a.VersionCode, &a.VersionName, &a.SHA256, &a.Size, &a.UploadedAt, &a.Note)
	return a, err
}

func (s *Server) apkByVersion(q queryer, versionCode int64) (*apkInfo, error) {
	a, err := scanAPK(q.QueryRow(`SELECT `+apkCols+` FROM apks WHERE version_code=?`, versionCode))
	if err == sql.ErrNoRows {
		return nil, errf(404, "no APK with version code %d", versionCode)
	}
	return a, err
}

func (s *Server) newestAPK(q queryer) (*apkInfo, error) {
	a, err := scanAPK(q.QueryRow(`SELECT ` + apkCols + ` FROM apks ORDER BY version_code DESC LIMIT 1`))
	if err == sql.ErrNoRows {
		return nil, errf(404, "no APK has been published")
	}
	return a, err
}

func (s *Server) apkJSON(a *apkInfo) map[string]any {
	return map[string]any{"version_code": a.VersionCode, "version_name": a.VersionName, "sha256": a.SHA256,
		"size": a.Size, "uploaded_at": s.iso(float64(a.UploadedAt)), "note": a.Note}
}

func (s *Server) adminAPKs(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.db.Query(`SELECT ` + apkCols + ` FROM apks ORDER BY version_code DESC`)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		a, err := scanAPK(rows)
		if err != nil {
			writeErr(w, err)
			return
		}
		out = append(out, s.apkJSON(a))
	}
	writeJSON(w, 200, out)
}

func pathVersionCode(r *http.Request) (int64, error) {
	v, err := strconv.ParseInt(r.PathValue("version"), 10, 64)
	if err != nil || v <= 0 {
		return 0, errf(400, "version code must be a positive number")
	}
	return v, nil
}

// adminAPKPut stores the request body as the APK of that version code. The caller states the
// version code and name (ngctl reads them from the file with aapt2); the app checks both again
// in the downloaded file before it installs anything.
func (s *Server) adminAPKPut(w http.ResponseWriter, r *http.Request) {
	versionCode, err := pathVersionCode(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	// A 30+ MB upload does not fit the server's ordinary read timeout.
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(20 * time.Minute))
	if err := os.MkdirAll(s.apks.dir, 0o750); err != nil {
		writeErr(w, err)
		return
	}
	tmp, err := os.CreateTemp(s.apks.dir, "upload-*.tmp")
	if err != nil {
		writeErr(w, err)
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, h), http.MaxBytesReader(w, r.Body, apkMaxSize))
	if err != nil {
		writeErr(w, errf(400, "upload: %v", err))
		return
	}
	if _, err := readAPKLayout(tmp, size); err != nil {
		writeErr(w, errf(400, "%v", err))
		return
	}
	info := &apkInfo{VersionCode: versionCode, VersionName: r.URL.Query().Get("version_name"),
		SHA256: hex.EncodeToString(h.Sum(nil)), Size: size, UploadedAt: time.Now().Unix(), Note: r.URL.Query().Get("note")}
	if want := r.URL.Query().Get("sha256"); want != "" && want != info.SHA256 {
		writeErr(w, errf(400, "the upload arrived damaged: sha256 %s, expected %s", info.SHA256, want))
		return
	}
	if err := tmp.Sync(); err != nil {
		writeErr(w, err)
		return
	}
	put := func(tx *sql.Tx, a *apkInfo) error {
		_, err := tx.Exec(`INSERT OR REPLACE INTO apks(`+apkCols+`) VALUES(?,?,?,?,?,?)`,
			a.VersionCode, a.VersionName, a.SHA256, a.Size, a.UploadedAt, a.Note)
		return err
	}
	prev := s.apks.info(versionCode)
	err = s.st.Write(func(tx *sql.Tx) error {
		if err := put(tx, info); err != nil {
			return err
		}
		return s.audit(tx, fmt.Sprintf("apk:%d", versionCode), "publish", "", info.SHA256)
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	// The record is committed; now the file. If the file cannot be put in place, the record
	// goes back to what it was: phones are told the checksum from the record, and a record
	// that describes another file would make every update fail.
	if err := os.Rename(tmp.Name(), s.apks.path(versionCode)); err != nil {
		rerr := s.st.Write(func(tx *sql.Tx) error {
			if prev != nil {
				return put(tx, prev)
			}
			_, err := tx.Exec(`DELETE FROM apks WHERE version_code=?`, versionCode)
			return err
		})
		if rerr != nil {
			log.Printf("apk %d: the record was not restored after a failed publish: %v", versionCode, rerr)
		}
		writeErr(w, err)
		return
	}
	s.apks.set(versionCode, info)
	writeJSON(w, 200, s.apkJSON(info))
}

func (s *Server) adminAPKDelete(w http.ResponseWriter, r *http.Request) {
	versionCode, err := pathVersionCode(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	err = s.st.Write(func(tx *sql.Tx) error {
		a, err := s.apkByVersion(tx, versionCode)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM apks WHERE version_code=?`, versionCode); err != nil {
			return err
		}
		return s.audit(tx, fmt.Sprintf("apk:%d", versionCode), "delete", a.SHA256, "")
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.apks.set(versionCode, nil)
	// After the commit: a file without a record is only wasted space, a record without a
	// file would be announced to phones.
	if err := os.Remove(s.apks.path(versionCode)); err != nil && !os.IsNotExist(err) {
		log.Printf("apk %d: file not removed: %v", versionCode, err)
	}
	writeJSON(w, 200, map[string]any{"deleted": versionCode})
}

// handleDeviceAPK serves a published APK to an approved device, for its self-update. Range
// requests work, so the app resumes a download a network switch interrupted.
func (s *Server) handleDeviceAPK(w http.ResponseWriter, r *http.Request, d *Device) {
	if d.Status != "approved" {
		writeErr(w, errf(403, "device is %s", d.Status))
		return
	}
	versionCode, err := pathVersionCode(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	a, err := s.apkByVersion(s.st.db, versionCode)
	if err != nil {
		writeErr(w, err)
		return
	}
	f, err := os.Open(s.apks.path(versionCode))
	if err != nil {
		writeErr(w, errf(404, "the APK file of version %d is missing", versionCode))
		return
	}
	defer f.Close()
	serveAPK(w, r, f, a, "")
}

// sentWriter notes what a response carried, to tell a finished download from a probe.
type sentWriter struct {
	http.ResponseWriter
	status int
	n      int64
}

func (s *sentWriter) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *sentWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.n += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the connection's deadlines.
func (s *sentWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// reachedEnd reports whether the whole body was written and it ended with the file's last
// byte: the full file, or the rest of it after an interrupted download.
func (s *sentWriter) reachedEnd() bool {
	h := s.Header()
	want, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64)
	if err != nil || want <= 0 || s.n != want {
		return false
	}
	switch s.status {
	case http.StatusOK:
		return true
	case http.StatusPartialContent:
		var from, to, total int64
		if _, err := fmt.Sscanf(h.Get("Content-Range"), "bytes %d-%d/%d", &from, &to, &total); err != nil {
			return false
		}
		return to == total-1
	}
	return false
}

// serveAPK streams an APK and reports whether the end of the file was delivered. A slow phone
// needs longer than the server's write timeout.
func serveAPK(rw http.ResponseWriter, r *http.Request, content io.ReadSeeker, a *apkInfo, downloadName string) bool {
	w := &sentWriter{ResponseWriter: rw}
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(45 * time.Minute))
	w.Header().Set("Content-Type", apkMimeType)
	w.Header().Set("Cache-Control", "no-store")
	if downloadName != "" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, downloadName))
	} else {
		w.Header().Set("X-Apk-Sha256", a.SHA256)
	}
	http.ServeContent(w, r, "", time.Unix(a.UploadedAt, 0), content)
	return w.reachedEnd()
}
