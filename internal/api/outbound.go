package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	mcrypto "mims/internal/crypto"
	"mims/internal/peer"
)

type PingBody struct {
	Msg string `json:"msg"`
}

type MessageBody struct {
	Text string `json:"text"`
}

type FileInitBody struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	MIME   string `json:"mime"`
}

type FileUploadBody struct {
	UploadID string `json:"upload_id"`
	DataB64  string `json:"data_b64"`
}

type FileCommitBody struct {
	UploadID string `json:"upload_id"`
}

func BuildSignedEnvelope(identity *mcrypto.Identity, fromUser, toUser, msgType string, body any) (mcrypto.Envelope, error) {
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return mcrypto.Envelope{}, err
	}
	nonce, err := mcrypto.RandomNonce(18)
	if err != nil {
		return mcrypto.Envelope{}, err
	}
	env := mcrypto.Envelope{
		Proto:           mcrypto.ProtocolAPIV1,
		Type:            msgType,
		FromUser:        fromUser,
		FromFingerprint: identity.Fingerprint,
		ToUser:          toUser,
		TS:              time.Now().Unix(),
		Nonce:           nonce,
		Body:            bodyBytes,
	}
	if err := mcrypto.SignEnvelope(identity.PrivateKey, &env); err != nil {
		return mcrypto.Envelope{}, err
	}
	return env, nil
}

func endpointURL(target peer.DiscoveredPeer, path string) string {
	return fmt.Sprintf("http://%s:%d%s", target.IP, target.TCPPort, path)
}

func postEnvelope(ctx context.Context, client *http.Client, url string, env mcrypto.Envelope) (map[string]any, int, error) {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	b, err := json.Marshal(env)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if len(bodyBytes) > 0 {
		_ = json.Unmarshal(bodyBytes, &out)
	}
	if resp.StatusCode >= 400 {
		msg := resp.Status
		if m, ok := out["message"].(string); ok && m != "" {
			msg = m
		}
		return out, resp.StatusCode, fmt.Errorf("%s", msg)
	}
	return out, resp.StatusCode, nil
}

func SendPing(ctx context.Context, client *http.Client, identity *mcrypto.Identity, fromUser string, target peer.DiscoveredPeer) (map[string]any, error) {
	env, err := BuildSignedEnvelope(identity, fromUser, target.User, "ping", PingBody{Msg: "ping"})
	if err != nil {
		return nil, err
	}
	out, _, err := postEnvelope(ctx, client, endpointURL(target, "/v1/ping"), env)
	return out, err
}

func SendMessage(ctx context.Context, client *http.Client, identity *mcrypto.Identity, fromUser string, target peer.DiscoveredPeer, text string) error {
	env, err := BuildSignedEnvelope(identity, fromUser, target.User, "message", MessageBody{Text: text})
	if err != nil {
		return err
	}
	_, _, err = postEnvelope(ctx, client, endpointURL(target, "/v1/message"), env)
	return err
}

func SendFile(ctx context.Context, client *http.Client, identity *mcrypto.Identity, fromUser string, target peer.DiscoveredPeer, filePath string) error {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	if len(data) > maxUploadBytes {
		return fmt.Errorf("file exceeds 25MB day-1 limit; future chunked upload is planned")
	}
	sum := sha256.Sum256(data)
	sumHex := hex.EncodeToString(sum[:])
	name := filePath
	if idx := strings.LastIndex(filePath, "/"); idx >= 0 && idx < len(filePath)-1 {
		name = filePath[idx+1:]
	}
	init := FileInitBody{Name: name, Size: int64(len(data)), SHA256: sumHex, MIME: "application/octet-stream"}
	envInit, err := BuildSignedEnvelope(identity, fromUser, target.User, "file_init", init)
	if err != nil {
		return err
	}
	res, _, err := postEnvelope(ctx, client, endpointURL(target, "/v1/file/init"), envInit)
	if err != nil {
		return err
	}
	uploadID, _ := res["upload_id"].(string)
	if uploadID == "" {
		return fmt.Errorf("missing upload_id from receiver")
	}
	upload := FileUploadBody{UploadID: uploadID, DataB64: base64.StdEncoding.EncodeToString(data)}
	envUpload, err := BuildSignedEnvelope(identity, fromUser, target.User, "file_upload", upload)
	if err != nil {
		return err
	}
	if _, _, err := postEnvelope(ctx, client, endpointURL(target, "/v1/file/upload"), envUpload); err != nil {
		return err
	}
	commit := FileCommitBody{UploadID: uploadID}
	envCommit, err := BuildSignedEnvelope(identity, fromUser, target.User, "file_commit", commit)
	if err != nil {
		return err
	}
	_, _, err = postEnvelope(ctx, client, endpointURL(target, "/v1/file/commit"), envCommit)
	return err
}
