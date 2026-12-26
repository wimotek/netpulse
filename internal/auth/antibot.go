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
		for key, stamps := range g.rateBuckets {
			kept := stamps[:0]
			for _, ts := range stamps {
				if now-ts < 3_600_000 {
					kept = append(kept, ts)
				}
			}
			if len(kept) == 0 {
				delete(g.rateBuckets, key)
			} else {
				g.rateBuckets[key] = kept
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
	if len(g.challenges) >= 20000 {
		for cid, ch := range g.challenges {
			if now > ch.ExpiresAt {
				delete(g.challenges, cid)
			}
		}
		if len(g.challenges) >= 20000 {
			for cid := range g.challenges {
				delete(g.challenges, cid)
				if len(g.challenges) < 15000 {
					break
				}
			}
		}
	}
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
		SVG:             renderDistortedSVG(answer, cfg.CaptchaDifficulty == "high"),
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

// glyphStrokes maps each character in captchaAlphabet to normalized polyline strokes in [0..1, 0..1].
// Rendering glyphs as perturbed vector paths (never <text> tags) prevents XML/DOM scraping and resists basic OCR.
var glyphStrokes = map[rune][][][2]float64{
	'2': {{{0.12, 0.24}, {0.32, 0.08}, {0.68, 0.08}, {0.86, 0.24}, {0.82, 0.44}, {0.50, 0.64}, {0.14, 0.90}, {0.88, 0.90}}},
	'3': {{{0.14, 0.20}, {0.36, 0.08}, {0.72, 0.10}, {0.84, 0.28}, {0.66, 0.48}, {0.42, 0.49}}, {{0.66, 0.48}, {0.86, 0.66}, {0.76, 0.88}, {0.38, 0.92}, {0.14, 0.80}}},
	'4': {{{0.68, 0.92}, {0.68, 0.08}, {0.14, 0.64}, {0.88, 0.64}}},
	'5': {{{0.84, 0.10}, {0.20, 0.10}, {0.18, 0.44}, {0.58, 0.42}, {0.84, 0.56}, {0.80, 0.82}, {0.52, 0.92}, {0.16, 0.84}}},
	'6': {{{0.80, 0.14}, {0.48, 0.08}, {0.20, 0.28}, {0.16, 0.66}, {0.34, 0.90}, {0.68, 0.90}, {0.84, 0.70}, {0.72, 0.48}, {0.38, 0.46}, {0.18, 0.60}}},
	'7': {{{0.14, 0.12}, {0.86, 0.12}, {0.56, 0.48}, {0.36, 0.92}}},
	'8': {{{0.48, 0.46}, {0.22, 0.34}, {0.24, 0.14}, {0.52, 0.08}, {0.78, 0.16}, {0.76, 0.36}, {0.48, 0.46}, {0.16, 0.66}, {0.20, 0.86}, {0.50, 0.92}, {0.82, 0.84}, {0.84, 0.64}, {0.48, 0.46}}},
	'9': {{{0.80, 0.34}, {0.64, 0.52}, {0.28, 0.50}, {0.16, 0.30}, {0.30, 0.10}, {0.68, 0.10}, {0.84, 0.32}, {0.78, 0.70}, {0.52, 0.90}, {0.20, 0.88}}},
	'A': {{{0.10, 0.92}, {0.50, 0.08}, {0.90, 0.92}}, {{0.26, 0.62}, {0.74, 0.62}}},
	'B': {{{0.18, 0.92}, {0.18, 0.10}, {0.62, 0.10}, {0.82, 0.24}, {0.76, 0.42}, {0.54, 0.48}, {0.18, 0.48}}, {{0.54, 0.48}, {0.82, 0.58}, {0.84, 0.80}, {0.60, 0.92}, {0.18, 0.92}}},
	'C': {{{0.86, 0.22}, {0.64, 0.08}, {0.34, 0.10}, {0.14, 0.34}, {0.14, 0.68}, {0.34, 0.90}, {0.66, 0.92}, {0.86, 0.78}}},
	'D': {{{0.18, 0.92}, {0.18, 0.10}, {0.56, 0.10}, {0.84, 0.30}, {0.84, 0.70}, {0.56, 0.92}, {0.18, 0.92}}},
	'E': {{{0.82, 0.10}, {0.20, 0.10}, {0.20, 0.90}, {0.84, 0.90}}, {{0.20, 0.49}, {0.72, 0.49}}},
	'F': {{{0.84, 0.10}, {0.20, 0.10}, {0.20, 0.92}}, {{0.20, 0.49}, {0.72, 0.49}}},
	'G': {{{0.84, 0.22}, {0.60, 0.08}, {0.30, 0.12}, {0.14, 0.38}, {0.14, 0.70}, {0.36, 0.92}, {0.72, 0.90}, {0.86, 0.70}, {0.86, 0.52}, {0.54, 0.52}}},
	'H': {{{0.18, 0.08}, {0.18, 0.92}}, {{0.82, 0.08}, {0.82, 0.92}}, {{0.18, 0.50}, {0.82, 0.50}}},
	'J': {{{0.76, 0.10}, {0.76, 0.68}, {0.60, 0.90}, {0.30, 0.90}, {0.14, 0.74}}},
	'K': {{{0.18, 0.08}, {0.18, 0.92}}, {{0.84, 0.10}, {0.22, 0.50}, {0.86, 0.92}}},
	'L': {{{0.22, 0.08}, {0.22, 0.90}, {0.84, 0.90}}},
	'M': {{{0.12, 0.92}, {0.16, 0.10}, {0.50, 0.60}, {0.84, 0.10}, {0.88, 0.92}}},
	'N': {{{0.18, 0.92}, {0.18, 0.10}, {0.82, 0.90}, {0.82, 0.08}}},
	'P': {{{0.20, 0.92}, {0.20, 0.10}, {0.64, 0.10}, {0.84, 0.26}, {0.80, 0.46}, {0.58, 0.56}, {0.20, 0.56}}},
	'Q': {{{0.50, 0.08}, {0.20, 0.24}, {0.14, 0.56}, {0.28, 0.84}, {0.60, 0.90}, {0.84, 0.70}, {0.84, 0.34}, {0.66, 0.12}, {0.50, 0.08}}, {{0.56, 0.66}, {0.90, 0.94}}},
	'R': {{{0.20, 0.92}, {0.20, 0.10}, {0.64, 0.10}, {0.84, 0.26}, {0.78, 0.46}, {0.54, 0.54}, {0.20, 0.54}}, {{0.50, 0.54}, {0.86, 0.92}}},
	'S': {{{0.82, 0.20}, {0.58, 0.08}, {0.24, 0.14}, {0.16, 0.32}, {0.36, 0.48}, {0.68, 0.56}, {0.84, 0.74}, {0.66, 0.90}, {0.30, 0.90}, {0.14, 0.78}}},
	'T': {{{0.10, 0.12}, {0.90, 0.12}}, {{0.50, 0.12}, {0.50, 0.92}}},
	'U': {{{0.16, 0.10}, {0.16, 0.68}, {0.34, 0.90}, {0.66, 0.90}, {0.84, 0.68}, {0.84, 0.10}}},
	'V': {{{0.12, 0.10}, {0.50, 0.92}, {0.88, 0.10}}},
	'W': {{{0.08, 0.10}, {0.26, 0.90}, {0.50, 0.42}, {0.74, 0.90}, {0.92, 0.10}}},
	'X': {{{0.14, 0.10}, {0.86, 0.92}}, {{0.86, 0.10}, {0.14, 0.92}}},
	'Y': {{{0.14, 0.10}, {0.50, 0.52}, {0.86, 0.10}}, {{0.50, 0.52}, {0.50, 0.92}}},
	'Z': {{{0.14, 0.12}, {0.86, 0.12}, {0.14, 0.90}, {0.88, 0.90}}},
}

func randFloat(minVal, maxVal float64) float64 {
	return minVal + (float64(randInt(0, 10000))/10000.0)*(maxVal-minVal)
}

func renderDistortedSVG(code string, highDifficulty bool) string {
	const width = 220
	const height = 72
	filterID := fmt.Sprintf("w%s", crypto.RandomHex(3))
	gradID := fmt.Sprintf("g%s", crypto.RandomHex(3))

	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" aria-label="Security Verification Image">`, width, height, width, height)

	// Per-challenge gradient background and organic turbulence displacement map
	freqX := randFloat(0.018, 0.032)
	freqY := randFloat(0.032, 0.055)
	dispScale := 3.4
	if highDifficulty {
		dispScale = 4.6
	}
	seed := randInt(1, 9999)
	bgColors := []string{"#0B1220", "#111A2E", "#0F172A", "#131C31"}
	bg1 := bgColors[randInt(0, len(bgColors))]
	bg2 := bgColors[randInt(0, len(bgColors))]

	fmt.Fprintf(&b, `<defs><linearGradient id="%s" x1="0%%" y1="0%%" x2="100%%" y2="100%%"><stop offset="0%%" stop-color="%s"/><stop offset="55%%" stop-color="#1A2742"/><stop offset="100%%" stop-color="%s"/></linearGradient>`, gradID, bg1, bg2)
	fmt.Fprintf(&b, `<filter id="%s" x="-12%%" y="-12%%" width="124%%" height="124%%"><feTurbulence type="fractalNoise" baseFrequency="%.3f %.3f" numOctaves="2" seed="%d" result="n"/><feDisplacementMap in="SourceGraphic" in2="n" scale="%.1f" xChannelSelector="R" yChannelSelector="G"/></filter></defs>`, filterID, freqX, freqY, seed, dispScale)

	fmt.Fprintf(&b, `<rect width="%d" height="%d" rx="8" fill="url(#%s)"/>`, width, height, gradID)

	// Layer 1: Warped mesh / background grid curves
	for i := 0; i < 6; i++ {
		yBase := 8 + i*11 + randInt(-3, 4)
		fmt.Fprintf(&b, `<path d="M-4 %d Q %d %d %d %d T %d %d" fill="none" stroke="#334155" stroke-width="0.9" opacity="0.45"/>`,
			yBase, randInt(40, 90), yBase+randInt(-10, 11), 110, yBase+randInt(-7, 8), width+4, yBase+randInt(-8, 9))
	}

	// Shared palette so foreground clutter overlaps glyph luminance/color spectrum
	inkPalette := []string{"#E2E8F0", "#CBD5E1", "#93C5FD", "#BAE6FD", "#A5B4FC", "#F1F5F9"}
	clutterPalette := []string{"#64748B", "#94A3B8", "#60A5FA", "#818CF8", "#CBD5E1"}

	// Layer 2: Decoy hollow rings and partial stroke fragments (confuses segmentation)
	decoyCount := 9
	if highDifficulty {
		decoyCount = 15
	}
	for i := 0; i < decoyCount; i++ {
		cx := randInt(10, width-10)
		cy := randInt(10, height-10)
		r := randFloat(3.0, 9.5)
		col := clutterPalette[randInt(0, len(clutterPalette))]
		op := randFloat(0.22, 0.48)
		if randInt(0, 2) == 0 {
			fmt.Fprintf(&b, `<circle cx="%d" cy="%d" r="%.1f" fill="none" stroke="%s" stroke-width="%.1f" opacity="%.2f"/>`, cx, cy, r, col, randFloat(0.9, 1.8), op)
		} else {
			dx := randInt(-16, 17)
			dy := randInt(-16, 17)
			fmt.Fprintf(&b, `<path d="M%d %d Q %d %d %d %d" fill="none" stroke="%s" stroke-width="%.1f" stroke-linecap="round" opacity="%.2f"/>`,
				cx, cy, cx+randInt(-10, 11), cy+randInt(-10, 11), cx+dx, cy+dy, col, randFloat(1.0, 2.2), op)
		}
	}

	// Layer 3: Warped vector-path glyphs (NO <text> elements anywhere)
	fmt.Fprintf(&b, `<g filter="url(#%s)" stroke-linecap="round" stroke-linejoin="round" fill="none">`, filterID)
	n := max(1, len(code))
	usableW := float64(width - 28)
	cellW := usableW / float64(n)
	for idx, ch := range code {
		strokes, ok := glyphStrokes[ch]
		if !ok {
			continue
		}
		gw := cellW * randFloat(0.76, 0.94)
		if highDifficulty {
			gw = cellW * randFloat(0.84, 1.04)
		}
		gh := randFloat(30.0, 38.0)
		ox := 14.0 + float64(idx)*cellW + (cellW-gw)/2.0 + randFloat(-3.5, 3.5)
		oy := (float64(height)-gh)/2.0 + randFloat(-7.0, 7.0)
		cx := ox + gw/2.0
		cy := oy + gh/2.0
		rot := randFloat(-26.0, 26.0)
		skewX := randFloat(-18.0, 18.0)
		ink := inkPalette[randInt(0, len(inkPalette))]
		strokeW := randFloat(2.5, 3.6)

		var d strings.Builder
		for _, poly := range strokes {
			for pIdx, pt := range poly {
				px := ox + pt[0]*gw + randFloat(-1.6, 1.6)
				py := oy + pt[1]*gh + randFloat(-1.6, 1.6)
				if pIdx == 0 {
					fmt.Fprintf(&d, "M%.1f %.1f ", px, py)
				} else {
					fmt.Fprintf(&d, "L%.1f %.1f ", px, py)
				}
			}
		}
		// Subtle echo stroke offset in high difficulty to break edge thinning
		if highDifficulty {
			fmt.Fprintf(&b, `<path d="%s" stroke="#38BDF8" stroke-width="%.1f" opacity="0.28" transform="translate(%.1f %.1f) rotate(%.1f %.1f %.1f) skewX(%.1f)"/>`,
				d.String(), strokeW+1.0, randFloat(-1.8, 1.8), randFloat(-1.5, 1.5), rot, cx, cy, skewX)
		}
		fmt.Fprintf(&b, `<path d="%s" stroke="%s" stroke-width="%.1f" transform="rotate(%.1f %.1f %.1f) skewX(%.1f)"/>`,
			d.String(), ink, strokeW, rot, cx, cy, skewX)
	}
	b.WriteString(`</g>`)

	// Layer 4: Foreground crossing Bézier splines using matching luminance colors
	splineCount := 5
	if highDifficulty {
		splineCount = 7
	}
	for i := 0; i < splineCount; i++ {
		y1 := randInt(6, height-6)
		y2 := randInt(6, height-6)
		c1x := randInt(25, width/2)
		c1y := randInt(-6, height+6)
		c2x := randInt(width/2, width-25)
		c2y := randInt(-6, height+6)
		col := clutterPalette[randInt(0, len(clutterPalette))]
		fmt.Fprintf(&b, `<path d="M-2 %d C %d %d %d %d %d %d" fill="none" stroke="%s" stroke-width="%.1f" opacity="%.2f"/>`,
			y1, c1x, c1y, c2x, c2y, width+2, y2, col, randFloat(1.0, 2.0), randFloat(0.38, 0.72))
	}

	// Layer 5: Speckle noise dots
	dotCount := 48
	if highDifficulty {
		dotCount = 78
	}
	for i := 0; i < dotCount; i++ {
		col := inkPalette[randInt(0, len(inkPalette))]
		fmt.Fprintf(&b, `<circle cx="%d" cy="%d" r="%.1f" fill="%s" opacity="%.2f"/>`,
			randInt(2, width-2), randInt(2, height-2), randFloat(0.7, 1.7), col, randFloat(0.25, 0.7))
	}

	b.WriteString(`</svg>`)
	return b.String()
}
