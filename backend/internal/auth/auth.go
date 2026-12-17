// Package auth answers "who is this?": password check, signed tokens and an
// in-memory user store. Standard library only (crypto/pbkdf2 needs Go 1.24+).
package auth

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"secplatform/internal/rbac"
)

const pbkdf2Iterations = 120_000

var (
	ErrBadCredentials = errors.New("invalid username or password")
	ErrBadToken       = errors.New("invalid or expired token")
	ErrNoSuchUser     = errors.New("no such user")
	ErrLocked         = errors.New("too many failed attempts; try again later")
)

type User struct {
	Username string
	Role     rbac.Role
	Disabled bool
	salt     []byte
	hash     []byte
}

// UserInfo is the public view of a user.
type UserInfo struct {
	Username string    `json:"username"`
	Role     rbac.Role `json:"role"`
	Disabled bool      `json:"disabled"`
}

func hashPassword(password string, salt []byte) []byte {
	// pbkdf2.Key only errors for an unsupported key length; 32 is fine.
	k, _ := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, 32)
	return k
}

// Store holds users in memory. Role is looked up on every request, so a role
// change or a disabled account takes effect immediately, not at token expiry.
type Store struct {
	mu       sync.RWMutex
	users    map[string]*User
	secret   []byte
	ttl      time.Duration
	failures map[string][]time.Time // username -> recent failed logins
}

func NewStore(secret []byte, ttl time.Duration) *Store {
	return &Store{users: map[string]*User{}, secret: secret, ttl: ttl, failures: map[string][]time.Time{}}
}

func (s *Store) Add(username, password string, role rbac.Role) error {
	if !rbac.ValidRole(role) {
		return errors.New("unknown role " + string(role))
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[username] = &User{Username: username, Role: role, salt: salt, hash: hashPassword(password, salt)}
	return nil
}

// Login checks the password and returns a signed token. It locks a username
// out for a minute after 5 failures in a minute (slows password guessing).
func (s *Store) Login(username, password string) (string, UserInfo, error) {
	now := time.Now()
	s.mu.Lock()
	recent := s.failures[username][:0]
	for _, t := range s.failures[username] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	s.failures[username] = recent
	locked := len(recent) >= 5
	u := s.users[username]
	s.mu.Unlock()
	if locked {
		return "", UserInfo{}, ErrLocked
	}

	// Always run the hash, even for unknown users, so timing does not reveal
	// which usernames exist.
	salt, want := make([]byte, 16), make([]byte, 32)
	if u != nil {
		salt, want = u.salt, u.hash
	}
	got := hashPassword(password, salt)
	ok := subtle.ConstantTimeCompare(got, want) == 1 && u != nil && !u.Disabled
	if !ok {
		s.mu.Lock()
		s.failures[username] = append(s.failures[username], now)
		s.mu.Unlock()
		return "", UserInfo{}, ErrBadCredentials
	}
	return s.issue(u.Username, now), info(u), nil
}

type claims struct {
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
}

func (s *Store) sign(payload []byte) []byte {
	m := hmac.New(sha256.New, s.secret)
	m.Write(payload)
	return m.Sum(nil)
}

func (s *Store) issue(username string, now time.Time) string {
	payload, _ := json.Marshal(claims{Sub: username, Exp: now.Add(s.ttl).Unix()})
	enc := base64.RawURLEncoding
	return enc.EncodeToString(payload) + "." + enc.EncodeToString(s.sign(payload))
}

// Authenticate verifies a token and returns the CURRENT user record.
func (s *Store) Authenticate(token string) (UserInfo, error) {
	enc := base64.RawURLEncoding
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return UserInfo{}, ErrBadToken
	}
	payload, err1 := enc.DecodeString(parts[0])
	sig, err2 := enc.DecodeString(parts[1])
	if err1 != nil || err2 != nil || !hmac.Equal(sig, s.sign(payload)) {
		return UserInfo{}, ErrBadToken
	}
	var c claims
	if json.Unmarshal(payload, &c) != nil || time.Now().Unix() >= c.Exp {
		return UserInfo{}, ErrBadToken
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	u := s.users[c.Sub]
	if u == nil || u.Disabled {
		return UserInfo{}, ErrBadToken
	}
	return info(u), nil
}

func info(u *User) UserInfo {
	return UserInfo{Username: u.Username, Role: u.Role, Disabled: u.Disabled}
}

// List returns every user, for the admin screen.
func (s *Store) List() []UserInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]UserInfo, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, info(u))
	}
	return out
}

// SetRole changes a user's role. Guard against removing the last admin.
func (s *Store) SetRole(username string, role rbac.Role) error {
	if !rbac.ValidRole(role) {
		return errors.New("unknown role")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[username]
	if u == nil {
		return ErrNoSuchUser
	}
	if u.Role == rbac.Admin && role != rbac.Admin {
		admins := 0
		for _, o := range s.users {
			if o.Role == rbac.Admin && !o.Disabled {
				admins++
			}
		}
		if admins <= 1 {
			return errors.New("cannot demote the last admin")
		}
	}
	u.Role = role
	return nil
}
