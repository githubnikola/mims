package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// MessageRecord is a persisted inbox entry.
type MessageRecord struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	From            string `json:"from"`
	To              string `json:"to"`
	TS              int64  `json:"ts"`
	Text            string `json:"text,omitempty"`
	FilePath        string `json:"file_path,omitempty"`
	FileName        string `json:"file_name,omitempty"`
	FileSize        int64  `json:"file_size,omitempty"`
	FileSHA256      string `json:"file_sha256,omitempty"`
	FromFingerprint string `json:"from_fingerprint"`
}

// ConversationSummary is returned to the UI.
type ConversationSummary struct {
	ConversationID string `json:"conversation_id"`
	PeerUser       string `json:"peer_user"`
	LastTS         int64  `json:"last_ts"`
	LastPreview    string `json:"last_preview"`
}

type Store struct {
	mu           sync.Mutex
	inboxDir     string
	filesDir     string
	messagesPath string
	indexPath    string
}

func New(dataDir string) (*Store, error) {
	inbox := filepath.Join(dataDir, "inbox")
	files := filepath.Join(inbox, "files")
	if err := os.MkdirAll(files, 0o755); err != nil {
		return nil, err
	}
	return &Store{
		inboxDir:     inbox,
		filesDir:     files,
		messagesPath: filepath.Join(inbox, "messages.jsonl"),
		indexPath:    filepath.Join(inbox, "index.json"),
	}, nil
}

func ConversationID(a, b string) string {
	if a > b {
		a, b = b, a
	}
	return a + "__" + b
}

func sanitizeFileName(name string) string {
	base := filepath.Base(name)
	base = strings.ReplaceAll(base, "..", "")
	base = strings.TrimSpace(base)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return "file"
	}
	r := strings.NewReplacer("/", "_", "\\", "_", "\x00", "_")
	return r.Replace(base)
}

func (s *Store) SaveIncomingFile(fromUser, toUser string, ts int64, name string, data []byte) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	conv := ConversationID(fromUser, toUser)
	convDir := filepath.Join(s.filesDir, conv)
	if err := os.MkdirAll(convDir, 0o755); err != nil {
		return "", "", err
	}
	safe := sanitizeFileName(name)
	fileName := fmt.Sprintf("%d_%s", ts, safe)
	full := filepath.Join(convDir, fileName)
	if err := os.WriteFile(full, data, 0o644); err != nil {
		return "", "", err
	}
	return full, safe, nil
}

func (s *Store) Append(rec MessageRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("%d-%s-%d", rec.TS, rec.From, time.Now().UnixNano())
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.messagesPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	idx, err := s.loadIndexLocked()
	if err != nil {
		return err
	}
	idx = append(idx, rec)
	return s.saveIndexLocked(idx)
}

func (s *Store) loadIndexLocked() ([]MessageRecord, error) {
	b, err := os.ReadFile(s.indexPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []MessageRecord{}, nil
		}
		return nil, err
	}
	var out []MessageRecord
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []MessageRecord{}
	}
	return out, nil
}

func (s *Store) saveIndexLocked(records []MessageRecord) error {
	b, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.indexPath, b, 0o644)
}

func (s *Store) LoadAll() ([]MessageRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, err := s.loadIndexLocked()
	if err == nil {
		return idx, nil
	}
	f, err := os.Open(s.messagesPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []MessageRecord{}, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []MessageRecord
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r MessageRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err == nil {
			out = append(out, r)
		}
	}
	return out, sc.Err()
}

func (s *Store) ListRecent(limit int) ([]MessageRecord, error) {
	recs, err := s.LoadAll()
	if err != nil {
		return nil, err
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].TS > recs[j].TS })
	if limit > 0 && len(recs) > limit {
		recs = recs[:limit]
	}
	return recs, nil
}

func (s *Store) GetByID(id string) (MessageRecord, bool, error) {
	recs, err := s.LoadAll()
	if err != nil {
		return MessageRecord{}, false, err
	}
	for _, r := range recs {
		if r.ID == id {
			return r, true, nil
		}
	}
	return MessageRecord{}, false, nil
}

func (s *Store) MessagesByConversation(conversationID string) ([]MessageRecord, error) {
	recs, err := s.LoadAll()
	if err != nil {
		return nil, err
	}
	out := make([]MessageRecord, 0)
	for _, r := range recs {
		if ConversationID(r.From, r.To) == conversationID {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TS < out[j].TS })
	return out, nil
}

func (s *Store) Conversations(localUser string) ([]ConversationSummary, error) {
	recs, err := s.LoadAll()
	if err != nil {
		return nil, err
	}
	byConv := map[string]ConversationSummary{}
	for _, r := range recs {
		conv := ConversationID(r.From, r.To)
		peer := r.From
		if peer == localUser {
			peer = r.To
		}
		preview := r.Text
		if r.Kind == "file" {
			preview = "[file] " + r.FileName
		}
		cur, ok := byConv[conv]
		if !ok || r.TS >= cur.LastTS {
			byConv[conv] = ConversationSummary{
				ConversationID: conv,
				PeerUser:       peer,
				LastTS:         r.TS,
				LastPreview:    preview,
			}
		}
	}
	out := make([]ConversationSummary, 0, len(byConv))
	for _, v := range byConv {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastTS > out[j].LastTS })
	return out, nil
}
