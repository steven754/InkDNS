// Package store 保存 AccessKey（AES-GCM 加密）与变更记录。
// 密钥文件与密文都在应用数据目录，权限 0600；界面只显示掩码。
package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Credentials struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
}

type Change struct {
	Time   string `json:"time"`
	Actor  string `json:"actor"`
	Action string `json:"action"` // add/update/delete/passnat
	Domain string `json:"domain"`
	Detail string `json:"detail"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
}

type Store struct {
	dir string
	mu  sync.Mutex
}

func New(dir string) *Store { return &Store{dir: dir} }

func (s *Store) key() ([]byte, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(s.dir, "key.bin")
	if b, err := os.ReadFile(path); err == nil && len(b) == 32 {
		return b, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func (s *Store) SaveCredentials(cred Credentials) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := s.key()
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	plain, _ := json.Marshal(cred)
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := gcm.Seal(nonce, nonce, plain, nil)
	return os.WriteFile(filepath.Join(s.dir, "credentials.enc"),
		[]byte(base64.StdEncoding.EncodeToString(sealed)), 0o600)
}

var ErrNoCredentials = errors.New("尚未配置 AccessKey")

func (s *Store) LoadCredentials() (Credentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(filepath.Join(s.dir, "credentials.enc"))
	if err != nil {
		return Credentials{}, ErrNoCredentials
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return Credentials{}, err
	}
	key, err := s.key()
	if err != nil {
		return Credentials{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return Credentials{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Credentials{}, err
	}
	if len(sealed) < gcm.NonceSize() {
		return Credentials{}, errors.New("凭据文件损坏")
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
	if err != nil {
		return Credentials{}, errors.New("凭据解密失败，请重新填写 AccessKey")
	}
	var cred Credentials
	if err := json.Unmarshal(plain, &cred); err != nil {
		return Credentials{}, err
	}
	return cred, nil
}

func (s *Store) ClearCredentials() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(filepath.Join(s.dir, "credentials.enc"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// MaskID 只露头尾：LTAI••••••••3f8a
func MaskID(id string) string {
	if len(id) <= 8 {
		return strings.Repeat("•", len(id))
	}
	return id[:4] + strings.Repeat("•", 8) + id[len(id)-4:]
}

func (s *Store) AppendChange(c Change) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.Time == "" {
		c.Time = time.Now().Format("2006-01-02 15:04:05")
	}
	changes := s.loadChangesLocked()
	changes = append([]Change{c}, changes...)
	if len(changes) > 500 {
		changes = changes[:500]
	}
	raw, _ := json.Marshal(changes)
	_ = os.MkdirAll(s.dir, 0o700)
	_ = os.WriteFile(filepath.Join(s.dir, "changes.json"), raw, 0o600)
}

func (s *Store) loadChangesLocked() []Change {
	raw, err := os.ReadFile(filepath.Join(s.dir, "changes.json"))
	if err != nil {
		return []Change{}
	}
	var changes []Change
	if json.Unmarshal(raw, &changes) != nil || changes == nil {
		return []Change{}
	}
	return changes
}

func (s *Store) Changes() []Change {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadChangesLocked()
}
