package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	sessionCookie = "mdweb_session"
	sessionTTL    = 8 * time.Hour
	maxFailures   = 10
	lockout       = 5 * time.Minute
)

type session struct {
	user    string
	csrf    string
	expires time.Time
}

// Auth: a single local administrator account (from .env). AD login comes in stage 3.
type Auth struct {
	user, password string

	mu       sync.Mutex
	sessions map[string]*session
	failures map[string]*failure
}

type failure struct {
	count int
	until time.Time
}

func NewAuth(user, password string) *Auth {
	return &Auth{user: user, password: password, sessions: map[string]*session{}, failures: map[string]*failure{}}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Locked reports whether the IP is temporarily locked out after too many failed attempts.
func (a *Auth) Locked(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.failures[ip]
	return f != nil && time.Now().Before(f.until)
}

// Login checks the credentials and creates a session; it returns the token or "".
func (a *Auth) Login(ip, user, password string) string {
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(a.user)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(password), []byte(a.password)) == 1
	a.mu.Lock()
	defer a.mu.Unlock()
	if !userOK || !passOK {
		f := a.failures[ip]
		if f == nil {
			f = &failure{}
			a.failures[ip] = f
		}
		f.count++
		if f.count >= maxFailures {
			f.until = time.Now().Add(lockout)
			f.count = 0
		}
		return ""
	}
	delete(a.failures, ip)
	token := randomHex(32)
	a.sessions[token] = &session{user: user, csrf: randomHex(16), expires: time.Now().Add(sessionTTL)}
	return token
}

func (a *Auth) Logout(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, token)
}

func (a *Auth) Session(r *http.Request) (*session, string) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[c.Value]
	if s == nil {
		return nil, ""
	}
	if time.Now().After(s.expires) {
		delete(a.sessions, c.Value)
		return nil, ""
	}
	return s, c.Value
}

// Require protects pages: it requires a session and, for POST, a valid CSRF token.
func (a *Auth) Require(next func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, _ := a.Session(r)
		if s == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost {
			if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(s.csrf)) != 1 {
				http.Error(w, "Invalid CSRF token. Please reload the page.", http.StatusForbidden)
				return
			}
		}
		next(w, r, s)
	}
}

func setSessionCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}
