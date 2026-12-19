package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/store"
)

const (
	captchaAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	captchaTTL      = 120 * time.Second
)

// ChallengeResponse mirrors the frontend CaptchaChallengeResponse JSON contract.
type ChallengeResponse struct {
	ChallengeID     string `json:"challengeId"`
	SVG             string `json:"svg"`
	PowSalt         string `json:"powSalt"`
	PowDifficulty   int    `json:"powDifficulty"`
	SliderTarget    int    `json:"sliderTarget"`
	RequireSlider   bool   `json:"requireSlider"`
	FailedAttempts  int    `json:"failedAttempts"`
	SliderThreshold int    `json:"sliderThreshold"`
	IssuedAt        int64  `json:"issuedAt"`
	ExpiresAt       int64  `json:"expiresAt"`
}

// VerifyRequest contains client-submitted challenge responses.
type VerifyRequest struct {
	ChallengeID string
	Answer      string
	PowNonce    string
	SliderValue *float64
	Honeypot    string
	IP          string
	Config      store.SecurityConfig
}

type storedChallenge struct {
	ID            string
	Answer        string
	PowSalt       string
	PowDifficulty int
	SliderTarget  int
	RequireSlider bool
	IssuedAt      int64
	ExpiresAt     int64
	IP            string
}

type failureRecord struct {
	Count         int
	LockedUntil   int64
	LastAttemptAt int64
}

// AntiBotGuard implements distorted SVG CAPTCHA, SHA-256 PoW, slider check, rate limiting, and IP lockout.
type AntiBotGuard struct {
	mu            sync.Mutex
	challenges    map[string]storedChallenge
	rateBuckets   map[string][]int64
	loginFailures map[string]failureRecord
}

// NewAntiBotGuard creates a concurrency-safe anti-bot guard with background garbage collection.
func NewAntiBotGuard() *AntiBotGuard {
	g := &AntiBotGuard{
		challenges:    make(map[string]storedChallenge),
		rateBuckets:   make(map[string][]int64),
		loginFailures: make(map[string]failureRecord),
	}
	go g.gcLoop()
	return g
}

func (g *AntiBotGuard) gcLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now().UnixMilli()
		g.mu.Lock()
		for id, ch := range g.challenges {
			if now > ch.ExpiresAt {
				delete(g.challenges, id)
			}
		}
		for key, rec := range g.loginFailures {
			if now-rec.LastAttemptAt > 3_600_000 && now > rec.LockedUntil {
				delete(g.loginFailures, key)
			}
		}
		g.mu.Unlock()
	}
}

// CheckRateLimit enforces a sliding-window rate limit per key.
func (g *AntiBotGuard) CheckRateLimit(key string, windowSeconds, maxRequests int) (allowed bool, retryAfterSec int) {
	if windowSeconds < 5 {
		windowSeconds = 5
	}
	if maxRequests < 1 {
		maxRequests = 1
	}
	now := time.Now().UnixMilli()
	windowMs := int64(windowSeconds) * 1000

	g.mu.Lock()
	defer g.mu.Unlock()

	existing := g.rateBuckets[key]
	kept := existing[:0]
	for _, ts := range existing {
		if now-ts < windowMs {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= maxRequests {
		oldest := kept[0]
		retryMs := oldest + windowMs - now
		retrySec := int(math.Ceil(float64(retryMs) / 1000.0))
		if retrySec < 1 {
			retrySec = 1
		}
		g.rateBuckets[key] = kept
		return false, retrySec
	}

	kept = append(kept, now)
	g.rateBuckets[key] = kept
	return true, 0
}

// CheckLockout inspects whether an IP is currently locked out.
func (g *AntiBotGuard) CheckLockout(ip string) (locked bool, retryAfterSec int, failures int) {
	g.mu.Lock()
	defer g.mu.Unlock()

	rec, ok := g.loginFailures[ip]
	if !ok {
		return false, 0, 0
	}
	now := time.Now().UnixMilli()
	if rec.LockedUntil > now {
		sec := int(math.Ceil(float64(rec.LockedUntil-now) / 1000.0))
		if sec < 1 {
			sec = 1
		}
		return true, sec, rec.Count
	}
	return false, 0, rec.Count
}

// RecordLoginFailure increments failed login counters and applies progressive lockout.
func (g *AntiBotGuard) RecordLoginFailure(ip string, maxAttempts, lockoutMinutes int) (locked bool, attemptsLeft int, retryAfterSec int) {
	if maxAttempts < 1 {
		maxAttempts = 5
	}
	if lockoutMinutes < 1 {
		lockoutMinutes = 15
	}
	now := time.Now().UnixMilli()

	g.mu.Lock()
	defer g.mu.Unlock()

	rec := g.loginFailures[ip]
	rec.Count++
	rec.LastAttemptAt = now

	if rec.Count >= maxAttempts {
		multiplier := min(4, rec.Count/maxAttempts)
		if multiplier < 1 {
			multiplier = 1
		}
		lockMs := int64(lockoutMinutes) * 60_000 * int64(multiplier)
		rec.LockedUntil = now + lockMs
		g.loginFailures[ip] = rec
		return true, 0, int(math.Ceil(float64(lockMs) / 1000.0))
	}

	g.loginFailures[ip] = rec
	return false, max(0, maxAttempts-rec.Count), 0
}

// ClearLoginFailures resets failure counters after a successful sign-in.
func (g *AntiBotGuard) ClearLoginFailures(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.loginFailures, ip)
}

// CreateChallenge generates a new single-use CAPTCHA + PoW + slider challenge.
func (g *AntiBotGuard) CreateChallenge(ip string, cfg store.SecurityConfig) ChallengeResponse {
	id := crypto.RandomHex(16)
	codeLen := 5
	if cfg.CaptchaDifficulty == "high" {
		codeLen = 6
	}
	var sb strings.Builder
	for i := 0; i < codeLen; i++ {
		sb.WriteByte(captchaAlphabet[randInt(0, len(captchaAlphabet))])
	}
	answer := sb.String()
	powSalt := crypto.RandomHex(12)
	powDiff := min(4, max(1, cfg.PowDifficulty))
	sliderTarget := randInt(22, 82)
	_, _, failedAttempts := g.CheckLockout(ip)
	sliderThreshold := 2
	requireSlider := cfg.RequireSliderVerify && failedAttempts >= sliderThreshold

	now := time.Now().UnixMilli()
	expiresAt := now + captchaTTL.Milliseconds()

	g.mu.Lock()
	g.challenges[id] = storedChallenge{
		ID:            id,
		Answer:        answer,
		PowSalt:       powSalt,
		PowDifficulty: powDiff,
		SliderTarget:  sliderTarget,
		RequireSlider: requireSlider,
		IssuedAt:      now,
		ExpiresAt:     expiresAt,
		IP:            ip,
	}
	g.mu.Unlock()

	return ChallengeResponse{
		ChallengeID:     id,
		SVG:             renderDistortedSVG(answer),
		PowSalt:         powSalt,
		PowDifficulty:   powDiff,
		SliderTarget:    sliderTarget,
		RequireSlider:   requireSlider,
		FailedAttempts:  failedAttempts,
		SliderThreshold: sliderThreshold,
		IssuedAt:        now,
		ExpiresAt:       expiresAt,
	}
}

// VerifyChallenge consumes and validates a challenge submission.
func (g *AntiBotGuard) VerifyChallenge(req VerifyRequest) (bool, string) {
	if strings.TrimSpace(req.Honeypot) != "" {
		return false, "BOT_HONEYPOT_TRIGGERED"
	}

	g.mu.Lock()
	ch, ok := g.challenges[req.ChallengeID]
	if ok {
		delete(g.challenges, req.ChallengeID)
	}
	g.mu.Unlock()

	if !ok {
		return false, "CAPTCHA_EXPIRED"
	}
	now := time.Now().UnixMilli()
	if now > ch.ExpiresAt {
		return false, "CAPTCHA_EXPIRED"
	}
	if req.Config.MinFormDwellMs > 0 && now-ch.IssuedAt < int64(req.Config.MinFormDwellMs) {
		return false, "BOT_TOO_FAST"
	}
	if !crypto.SafeEqual(strings.ToUpper(strings.TrimSpace(req.Answer)), ch.Answer) {
		return false, "CAPTCHA_INVALID"
	}

	// Verify SHA-256 Proof-of-Work: sha256(powSalt + ":" + powNonce) starts with powDifficulty hex zeros
	sum := sha256.Sum256([]byte(ch.PowSalt + ":" + strings.TrimSpace(req.PowNonce)))
	hexDigest := hex.EncodeToString(sum[:])
	prefix := strings.Repeat("0", ch.PowDifficulty)
	if !strings.HasPrefix(hexDigest, prefix) {
		return false, "POW_INVALID"
	}

	if ch.RequireSlider {
		if req.SliderValue == nil || math.Abs(*req.SliderValue-float64(ch.SliderTarget)) > 6.0 {
			return false, "SLIDER_INVALID"
		}
	}
	return true, ""
}

func randInt(minVal, maxExclusive int) int {
	if maxExclusive <= minVal {
		return minVal
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxExclusive-minVal)))
	if err != nil {
		return minVal
	}
	return minVal + int(n.Int64())
}

func renderDistortedSVG(code string) string {
	var b strings.Builder
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" width="210" height="64" viewBox="0 0 210 64" role="img" aria-label="Security CAPTCHA">`)
	b.WriteString(`<rect width="210" height="64" rx="8" fill="#0F172A"/>`)
	for i := 0; i < 6; i++ {
		x1 := randInt(0, 210)
		y1 := randInt(0, 64)
		x2 := randInt(0, 210)
		y2 := randInt(0, 64)
		fmt.Fprintf(&b, `<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#334155" stroke-width="1.2" opacity="0.65"/>`, x1, y1, x2, y2)
	}
	step := 180 / max(1, len(code))
	for idx, ch := range code {
		x := 18 + idx*step + randInt(-3, 4)
		y := 42 + randInt(-5, 6)
		rot := randInt(-22, 23)
		fmt.Fprintf(&b, `<text x="%d" y="%d" fill="#F8FAFC" font-family="monospace" font-size="26" font-weight="700" transform="rotate(%d %d %d)">%c</text>`, x, y, rot, x, y, ch)
	}
	b.WriteString(`</svg>`)
	return b.String()
}
