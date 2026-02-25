package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	mcrypto "mims/internal/crypto"
	"mims/internal/peer"
	"mims/internal/store"
)

const maxUploadBytes = 25 * 1024 * 1024

type jsonErr struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type fileInitBody struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	MIME   string `json:"mime"`
}

type fileUploadBody struct {
	UploadID string `json:"upload_id"`
	DataB64  string `json:"data_b64"`
}

type fileCommitBody struct {
	UploadID string `json:"upload_id"`
}

type messageBody struct {
	Text string `json:"text"`
}

type uploadSession struct {
	ID              string
	FromUser        string
	FromFingerprint string
	ToUser          string
	TS              int64
	Meta            fileInitBody
	Data            []byte
}

// Server handles peer-to-peer signed API traffic.
type Server struct {
	User     string
	DataDir  string
	Store    *store.Store
	Nonce    *mcrypto.NonceCache
	HTTPPort int

	uploadMu sync.Mutex
	uploads  map[string]*uploadSession
}

func NewServer(user, dataDir string, st *store.Store, httpPort int) *Server {
	return &Server{
		User:     user,
		DataDir:  dataDir,
		Store:    st,
		Nonce:    mcrypto.NewNonceCache(5 * time.Minute),
		HTTPPort: httpPort,
		uploads:  map[string]*uploadSession{},
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, jsonErr{Code: code, Message: message})
}

func remoteIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Server) loadTrustedByFingerprint(fp string) (string, peer.TrustedPeer, error) {
	trust, err := peer.LoadTrust(s.DataDir)
	if err != nil {
		return "", peer.TrustedPeer{}, err
	}
	user, t, ok := peer.FindTrustedByFingerprint(trust, fp)
	if !ok {
		return "", peer.TrustedPeer{}, errors.New("untrusted fingerprint")
	}
	return user, t, nil
}

func (s *Server) updateTrustSeen(user, ip string, old peer.TrustedPeer) {
	trust, err := peer.LoadTrust(s.DataDir)
	if err != nil {
		return
	}
	t := trust[user]
	t.LastSeen = time.Now().Unix()
	t.LastIP = ip
	if t.Fingerprint == "" {
		t = old
		t.LastSeen = time.Now().Unix()
		t.LastIP = ip
	}
	trust[user] = t
	_ = peer.SaveTrust(s.DataDir, trust)
}

func (s *Server) verifyEnvelope(r *http.Request, env mcrypto.Envelope, expectedType string) (peer.TrustedPeer, error) {
	// Reject anything that does not match the expected protocol/type envelope.
	if env.Proto != mcrypto.ProtocolAPIV1 {
		return peer.TrustedPeer{}, errors.New("invalid proto")
	}
	if env.Type != expectedType {
		return peer.TrustedPeer{}, errors.New("invalid type")
	}
	if expectedType == "ping" {
		if env.ToUser != "" && env.ToUser != s.User {
			return peer.TrustedPeer{}, errors.New("to_user mismatch")
		}
	} else if env.ToUser != s.User {
		return peer.TrustedPeer{}, errors.New("to_user mismatch")
	}
	if env.Nonce == "" {
		return peer.TrustedPeer{}, errors.New("missing nonce")
	}
	// Enforce a tight timestamp window to reduce replay surface.
	delta := time.Now().Unix() - env.TS
	if delta > 120 || delta < -120 {
		return peer.TrustedPeer{}, errors.New("timestamp out of acceptable window")
	}

	user, trusted, err := s.loadTrustedByFingerprint(env.FromFingerprint)
	if err != nil {
		return peer.TrustedPeer{}, err
	}
	pub, err := mcrypto.ParsePublicKeyB64(trusted.PublicKeyB64)
	if err != nil {
		return peer.TrustedPeer{}, err
	}
	ok, err := mcrypto.VerifyEnvelope(pub, env)
	if err != nil {
		return peer.TrustedPeer{}, err
	}
	if !ok {
		return peer.TrustedPeer{}, errors.New("signature invalid")
	}

	// Replay protection: nonces are tracked for a short TTL in memory.
	nonceKey := env.FromFingerprint + ":" + env.Nonce
	if s.Nonce.SeenOrAdd(nonceKey, time.Now()) {
		return peer.TrustedPeer{}, errors.New("replay detected")
	}
	s.updateTrustSeen(user, remoteIP(r), trusted)
	return trusted, nil
}

func decodeEnvelope(r *http.Request) (mcrypto.Envelope, error) {
	defer r.Body.Close()
	var env mcrypto.Envelope
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&env); err != nil {
		return env, err
	}
	return env, nil
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	env, err := decodeEnvelope(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	if _, err := s.verifyEnvelope(r, env, "ping"); err != nil {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "your_ip": remoteIP(r), "server_ts": time.Now().Unix()})
}

func (s *Server) handleMessage(w http.ResponseWriter, r *http.Request) {
	env, err := decodeEnvelope(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	if _, err := s.verifyEnvelope(r, env, "message"); err != nil {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	var body messageBody
	if err := json.Unmarshal(env.Body, &body); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_body", err.Error())
		return
	}
	rec := store.MessageRecord{
		Kind:            "message",
		From:            env.FromUser,
		To:              env.ToUser,
		TS:              env.TS,
		Text:            body.Text,
		FromFingerprint: env.FromFingerprint,
	}
	if err := s.Store.Append(rec); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleFileInit(w http.ResponseWriter, r *http.Request) {
	env, err := decodeEnvelope(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	if _, err := s.verifyEnvelope(r, env, "file_init"); err != nil {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	var body fileInitBody
	if err := json.Unmarshal(env.Body, &body); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_body", err.Error())
		return
	}
	if body.Size > maxUploadBytes {
		writeAPIError(w, http.StatusBadRequest, "file_too_large", "file exceeds 25MB day-1 limit; future chunked upload is planned")
		return
	}
	uploadID, err := mcrypto.RandomNonce(18)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "random_error", err.Error())
		return
	}
	s.uploadMu.Lock()
	s.uploads[uploadID] = &uploadSession{
		ID:              uploadID,
		FromUser:        env.FromUser,
		FromFingerprint: env.FromFingerprint,
		ToUser:          env.ToUser,
		TS:              env.TS,
		Meta:            body,
	}
	s.uploadMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"upload_id": uploadID})
}

func (s *Server) handleFileUpload(w http.ResponseWriter, r *http.Request) {
	env, err := decodeEnvelope(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	if _, err := s.verifyEnvelope(r, env, "file_upload"); err != nil {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	var body fileUploadBody
	if err := json.Unmarshal(env.Body, &body); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_body", err.Error())
		return
	}
	s.uploadMu.Lock()
	u, ok := s.uploads[body.UploadID]
	s.uploadMu.Unlock()
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "upload_not_found", "upload id not found")
		return
	}
	if u.FromFingerprint != env.FromFingerprint || u.FromUser != env.FromUser {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", "upload ownership mismatch")
		return
	}
	data, err := base64.StdEncoding.DecodeString(body.DataB64)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_body", err.Error())
		return
	}
	if len(data) > maxUploadBytes {
		writeAPIError(w, http.StatusBadRequest, "file_too_large", "file exceeds 25MB day-1 limit; future chunked upload is planned")
		return
	}
	u.Data = data
	s.uploadMu.Lock()
	s.uploads[body.UploadID] = u
	s.uploadMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleFileCommit(w http.ResponseWriter, r *http.Request) {
	env, err := decodeEnvelope(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_json", err.Error())
		return
	}
	if _, err := s.verifyEnvelope(r, env, "file_commit"); err != nil {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	var body fileCommitBody
	if err := json.Unmarshal(env.Body, &body); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_body", err.Error())
		return
	}

	s.uploadMu.Lock()
	u, ok := s.uploads[body.UploadID]
	if ok {
		delete(s.uploads, body.UploadID)
	}
	s.uploadMu.Unlock()
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "upload_not_found", "upload id not found")
		return
	}
	if u.FromFingerprint != env.FromFingerprint || u.FromUser != env.FromUser {
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", "upload ownership mismatch")
		return
	}
	if int64(len(u.Data)) != u.Meta.Size {
		writeAPIError(w, http.StatusBadRequest, "size_mismatch", "uploaded data size does not match file_init size")
		return
	}
	sum := sha256.Sum256(u.Data)
	sumHex := hex.EncodeToString(sum[:])
	if u.Meta.SHA256 != "" && sumHex != u.Meta.SHA256 {
		writeAPIError(w, http.StatusBadRequest, "hash_mismatch", "uploaded data sha256 mismatch")
		return
	}
	path, safeName, err := s.Store.SaveIncomingFile(u.FromUser, u.ToUser, u.TS, u.Meta.Name, u.Data)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	rec := store.MessageRecord{
		Kind:            "file",
		From:            u.FromUser,
		To:              u.ToUser,
		TS:              u.TS,
		FilePath:        path,
		FileName:        safeName,
		FileSize:        u.Meta.Size,
		FileSHA256:      sumHex,
		FromFingerprint: u.FromFingerprint,
	}
	if err := s.Store.Append(rec); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ping", s.handlePing)
	mux.HandleFunc("/v1/message", s.handleMessage)
	mux.HandleFunc("/v1/file/init", s.handleFileInit)
	mux.HandleFunc("/v1/file/upload", s.handleFileUpload)
	mux.HandleFunc("/v1/file/commit", s.handleFileCommit)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": s.User, "ts": time.Now().Unix()})
	})
	return mux
}

func (s *Server) Run(ctx context.Context) error {
	addr := fmt.Sprintf(":%d", s.HTTPPort)
	srv := &http.Server{
		Addr:     addr,
		Handler:  s.Handler(),
		ErrorLog: log.New(log.Writer(), "api-http ", log.LstdFlags|log.Lmicroseconds),
	}
	log.Printf("api server listening addr=%s user=%s", addr, s.User)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	err := srv.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("api server stopped addr=%s err=%v", addr, err)
		return err
	}
	log.Printf("api server stopped addr=%s clean=true", addr)
	return nil
}
