package ui

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"mims/internal/api"
	mcrypto "mims/internal/crypto"
	"mims/internal/discovery"
	"mims/internal/peer"
	"mims/internal/store"
)

//go:embed uiassets/*
var assets embed.FS

type sendReq struct {
	ToUser   string `json:"to_user"`
	Text     string `json:"text"`
	FilePath string `json:"file_path"`
}

type openReq struct {
	ID string `json:"id"`
}

// Server hosts the local-only web UI and localhost helper endpoints.
type Server struct {
	User          string
	DataDir       string
	UIPort        int
	DiscoveryPort int
	Store         *store.Store
	Identity      *mcrypto.Identity
}

func NewServer(user, dataDir string, uiPort, discoveryPort int, st *store.Store, identity *mcrypto.Identity) *Server {
	return &Server{
		User:          user,
		DataDir:       dataDir,
		UIPort:        uiPort,
		DiscoveryPort: discoveryPort,
		Store:         st,
		Identity:      identity,
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) active() bool {
	return strings.TrimSpace(s.User) != "" && s.Store != nil && s.Identity != nil
}

func (s *Server) statusPayload() map[string]any {
	status := "requires_config"
	message := "requires config to be active"
	if s.active() {
		status = "active"
		message = ""
	}
	out := map[string]any{
		"ok":     true,
		"status": status,
		"user":   s.User,
	}
	if message != "" {
		out["message"] = message
	}
	return out
}

func (s *Server) requireActive(w http.ResponseWriter) bool {
	if s.active() {
		return true
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{
		"error":   "requires config to be active",
		"status":  "requires_config",
		"message": "requires config to be active",
	})
	return false
}

func (s *Server) discoverAndSelect(toUser string) (peer.DiscoveredPeer, error) {
	if !s.active() {
		return peer.DiscoveredPeer{}, fmt.Errorf("requires config to be active")
	}
	fresh, _ := discovery.ProbePeers(s.DiscoveryPort, 800*time.Millisecond)
	cached, _ := peer.LoadCache(s.DataDir)
	merged := peer.MergeCache(cached, fresh)
	_ = peer.SaveCache(s.DataDir, merged)
	p, ok := peer.NewestByUser(merged, toUser)
	if !ok {
		return peer.DiscoveredPeer{}, fmt.Errorf("user %q not discovered", toUser)
	}
	return p, nil
}

func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	if !s.requireActive(w) {
		return
	}
	cache, _ := peer.LoadCache(s.DataDir)
	trust, _ := peer.LoadTrust(s.DataDir)
	trustedByFP := map[string]bool{}
	for _, t := range trust {
		trustedByFP[t.Fingerprint] = true
	}
	out := make([]map[string]any, 0, len(cache))
	for _, p := range cache {
		out = append(out, map[string]any{
			"user":        p.User,
			"ip":          p.IP,
			"fingerprint": p.Fingerprint,
			"last_seen":   p.LastSeen,
			"trusted":     trustedByFP[p.Fingerprint],
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleConversations(w http.ResponseWriter, r *http.Request) {
	if !s.requireActive(w) {
		return
	}
	c, err := s.Store.Conversations(s.User)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleMessages(w http.ResponseWriter, r *http.Request) {
	if !s.requireActive(w) {
		return
	}
	id := r.URL.Query().Get("conversation_id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "conversation_id required"})
		return
	}
	m, err := s.Store.MessagesByConversation(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) handleSend(w http.ResponseWriter, r *http.Request) {
	if !s.requireActive(w) {
		return
	}
	defer r.Body.Close()
	var req sendReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if req.ToUser == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "to_user required"})
		return
	}
	target, err := s.discoverAndSelect(req.ToUser)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if req.Text != "" {
		if err := api.SendMessage(ctx, nil, s.Identity, s.User, target, req.Text); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		rec := store.MessageRecord{
			Kind:            "message",
			From:            s.User,
			To:              target.User,
			TS:              time.Now().Unix(),
			Text:            req.Text,
			FromFingerprint: s.Identity.Fingerprint,
		}
		if err := s.Store.Append(rec); err != nil {
			log.Printf("ui send warning: message delivered but local save failed err=%v", err)
		}
	}
	if req.FilePath != "" {
		if err := api.SendFile(ctx, nil, s.Identity, s.User, target, req.FilePath); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		size := int64(0)
		if info, err := os.Stat(req.FilePath); err == nil {
			size = info.Size()
		}
		rec := store.MessageRecord{
			Kind:            "file",
			From:            s.User,
			To:              target.User,
			TS:              time.Now().Unix(),
			FilePath:        req.FilePath,
			FileName:        filepath.Base(req.FilePath),
			FileSize:        size,
			FromFingerprint: s.Identity.Fingerprint,
		}
		if err := s.Store.Append(rec); err != nil {
			log.Printf("ui send warning: file delivered but local save failed err=%v", err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func openPath(path string) error {
	if runtime.GOOS == "darwin" {
		return exec.Command("open", path).Run()
	}
	return exec.Command("xdg-open", path).Run()
}

func (s *Server) handleOpen(w http.ResponseWriter, r *http.Request) {
	if !s.requireActive(w) {
		return
	}
	defer r.Body.Close()
	var req openReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	rec, ok, err := s.Store.GetByID(req.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "message not found"})
		return
	}
	if rec.Kind == "file" && rec.FilePath != "" {
		if err := openPath(rec.FilePath); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "text": rec.Text})
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	fileServer := http.FileServer(http.FS(assets))
	mux.Handle("/uiassets/", http.StripPrefix("/", fileServer))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		b, err := assets.ReadFile("uiassets/index.html")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/ui/peers", s.handlePeers)
	mux.HandleFunc("/ui/conversations", s.handleConversations)
	mux.HandleFunc("/ui/messages", s.handleMessages)
	mux.HandleFunc("/ui/send", s.handleSend)
	mux.HandleFunc("/ui/open", s.handleOpen)
	mux.HandleFunc("/ui/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.statusPayload())
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.statusPayload())
	})
	return mux
}

func (s *Server) Run(ctx context.Context) error {
	addr := fmt.Sprintf("127.0.0.1:%d", s.UIPort)
	httpSrv := &http.Server{
		Addr:     addr,
		Handler:  s.Handler(),
		ErrorLog: log.New(log.Writer(), "ui-http ", log.LstdFlags|log.Lmicroseconds),
	}
	log.Printf("ui server listening addr=%s user=%s status=%s", addr, s.User, s.statusPayload()["status"])
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()
	err := httpSrv.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("ui server stopped addr=%s err=%v", addr, err)
		return err
	}
	log.Printf("ui server stopped addr=%s clean=true", addr)
	return nil
}
