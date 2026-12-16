package web

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	fineStep    = 5 * time.Second
	finePoints  = 720 // 1 hour
	coarseStep  = time.Minute
	coarsePoint = 1440 // 24 hours
)

// point is one rate sample: unix seconds, rx and tx in bits per second.
type point [3]float64

type ring struct {
	Points []point `json:"points"`
	max    int
}

func (r *ring) add(p point) {
	r.Points = append(r.Points, p)
	if len(r.Points) > r.max {
		r.Points = r.Points[len(r.Points)-r.max:]
	}
}

type devHistory struct {
	fine, coarse   ring
	lastRx, lastTx uint64
	lastAt         time.Time
	accRx, accTx   float64 // rate sums for the current coarse bucket
	accN           int
	bucket         int64
}

// sampler records per-interface throughput in memory and persists the
// 24-hour series so a restart does not wipe the graphs.
type sampler struct {
	devices  func() []string
	read     func(dev, stat string) uint64
	persistf string

	mu   sync.Mutex
	hist map[string]*devHistory
}

func newSampler(devices func() []string, persist string) *sampler {
	s := &sampler{devices: devices, read: readStat, persistf: persist, hist: map[string]*devHistory{}}
	s.load()
	return s
}

func (s *sampler) run() {
	t := time.NewTicker(fineStep)
	defer t.Stop()
	for now := range t.C {
		s.sample(now)
	}
}

func (s *sampler) history(dev string) *devHistory {
	h := s.hist[dev]
	if h == nil {
		h = &devHistory{fine: ring{max: finePoints}, coarse: ring{max: coarsePoint}}
		s.hist[dev] = h
	}
	return h
}

func (s *sampler) sample(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	flushed := false
	for _, dev := range s.devices() {
		h := s.history(dev)
		rx, tx := s.read(dev, "rx_bytes"), s.read(dev, "tx_bytes")
		prevAt := h.lastAt
		prevRx, prevTx := h.lastRx, h.lastTx
		h.lastRx, h.lastTx, h.lastAt = rx, tx, now
		// Skip the first sample and counter resets (interface recreated).
		if prevAt.IsZero() || rx < prevRx || tx < prevTx {
			continue
		}
		secs := now.Sub(prevAt).Seconds()
		if secs <= 0 {
			continue
		}
		p := point{float64(now.Unix()), float64(rx-prevRx) * 8 / secs, float64(tx-prevTx) * 8 / secs}
		h.fine.add(p)

		b := now.Truncate(coarseStep).Unix()
		if h.bucket != 0 && b != h.bucket && h.accN > 0 {
			h.coarse.add(point{float64(h.bucket), h.accRx / float64(h.accN), h.accTx / float64(h.accN)})
			h.accRx, h.accTx, h.accN = 0, 0, 0
			flushed = true
		}
		h.bucket = b
		h.accRx += p[1]
		h.accTx += p[2]
		h.accN++
	}
	if flushed {
		s.saveLocked()
	}
}

// series returns a copy of the requested range for one device.
func (s *sampler) series(dev string, day bool) []point {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hist[dev]
	if h == nil {
		return []point{}
	}
	src := h.fine.Points
	if day {
		src = h.coarse.Points
	}
	return append([]point{}, src...)
}

func (s *sampler) load() {
	b, err := os.ReadFile(s.persistf)
	if err != nil {
		return
	}
	var saved map[string][]point
	if json.Unmarshal(b, &saved) != nil {
		return
	}
	cutoff := float64(time.Now().Add(-24 * time.Hour).Unix())
	for dev, pts := range saved {
		h := s.history(dev)
		for _, p := range pts {
			if p[0] >= cutoff {
				h.coarse.add(p)
			}
		}
	}
}

func (s *sampler) saveLocked() {
	if s.persistf == "" {
		return
	}
	out := map[string][]point{}
	for dev, h := range s.hist {
		out[dev] = h.coarse.Points
	}
	b, err := json.Marshal(out)
	if err != nil {
		return
	}
	tmp := s.persistf + ".tmp"
	if os.MkdirAll(filepath.Dir(tmp), 0o755) == nil && os.WriteFile(tmp, b, 0o644) == nil {
		os.Rename(tmp, s.persistf)
	}
}
