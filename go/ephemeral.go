package passgate

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// EphemeralStore keeps what passgate needs for minutes: pending email codes, step-up grants,
// DBSC challenges, single-use nonces and the counts behind every attempt limit. Keys are
// namespaced by passgate ("code:…", "stepup:…", "fail:pw:…"); values are opaque bytes. Every
// call gets the current time, so expiry follows the service's clock.
//
// The default, MemoryEphemeral, keeps it in the process: lost on a restart and not seen by other
// instances. Instances behind a load balancer share one (WithEphemeralStore): the sqlite
// package's Store implements it, and so can any shared key-value store. Such an implementation
// makes Take and PutNew atomic (one caller gets the value; one caller keeps the key), as GETDEL
// and SET NX are in Redis. Hit may count a few concurrent hits past max.
//
// A store may also have Unhit (see HitReleaser).
//
// If a call fails, passgate fails closed: the limit refuses, the code or nonce does not count,
// and the error is logged.
type EphemeralStore interface {
	// Put keeps value under key until expires, replacing what was there.
	Put(ctx context.Context, key string, value []byte, now, expires time.Time) error
	// PutNew keeps value under key until expires only if no live value is there, and says
	// whether it was kept.
	PutNew(ctx context.Context, key string, value []byte, now, expires time.Time) (bool, error)
	// Take removes the value under key and returns it, if it has not expired.
	Take(ctx context.Context, key string, now time.Time) ([]byte, bool, error)
	// Hits counts key's hits in the last window (later than now minus window).
	Hits(ctx context.Context, key string, now time.Time, window time.Duration) (int, error)
	// Hit counts a hit for key at now if it had fewer than max in the last window, and says
	// whether it was counted. Hits older than the window can be forgotten.
	Hit(ctx context.Context, key string, now time.Time, window time.Duration, max int) (bool, error)
	// Clear forgets the value and the hits under key.
	Clear(ctx context.Context, key string) error
}

// HitReleaser is an EphemeralStore that can give back one hit of key, the latest: an attempt is
// counted before its secret is checked, and a right one is given back. With a store that cannot,
// successful sign-ins count towards the per-IP limit too.
type HitReleaser interface {
	Unhit(ctx context.Context, key string) error
}

// WithEphemeralStore keeps short-lived state in store instead of this process's memory: one
// shared by every instance, such as the sqlite package's Store.
func WithEphemeralStore(store EphemeralStore) Option {
	return func(s *Service) {
		if store != nil {
			s.eph = store
		}
	}
}

// MemoryEphemeral is the default EphemeralStore: in this process, lost on a restart.
type MemoryEphemeral struct {
	mu         sync.Mutex
	values     map[string]memValue
	hits       map[string][]time.Time
	sinceSweep int
}

type memValue struct {
	value   []byte
	expires time.Time
}

// NewMemoryEphemeral returns an empty MemoryEphemeral.
func NewMemoryEphemeral() *MemoryEphemeral {
	return &MemoryEphemeral{values: map[string]memValue{}, hits: map[string][]time.Time{}}
}

// sweep drops what has expired every 1024 writes (hits older than a day are past any window).
func (m *MemoryEphemeral) sweep(now time.Time) {
	m.sinceSweep++
	if m.sinceSweep < 1024 {
		return
	}
	m.sinceSweep = 0
	for k, v := range m.values {
		if !now.Before(v.expires) {
			delete(m.values, k)
		}
	}
	for k, list := range m.hits {
		kept := within(list, now, 24*time.Hour)
		if len(kept) == 0 {
			delete(m.hits, k)
		} else {
			m.hits[k] = kept
		}
	}
}

func within(list []time.Time, now time.Time, window time.Duration) []time.Time {
	cutoff := now.Add(-window)
	out := list[:0]
	for _, t := range list {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	return out
}

func (m *MemoryEphemeral) Put(_ context.Context, key string, value []byte, now, expires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep(now)
	m.values[key] = memValue{value: append([]byte(nil), value...), expires: expires}
	return nil
}

func (m *MemoryEphemeral) PutNew(_ context.Context, key string, value []byte, now, expires time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep(now)
	if v, ok := m.values[key]; ok && now.Before(v.expires) {
		return false, nil
	}
	m.values[key] = memValue{value: append([]byte(nil), value...), expires: expires}
	return true, nil
}

func (m *MemoryEphemeral) Take(_ context.Context, key string, now time.Time) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.values[key]
	if !ok {
		return nil, false, nil
	}
	delete(m.values, key)
	if !now.Before(v.expires) {
		return nil, false, nil
	}
	return v.value, true, nil
}

func (m *MemoryEphemeral) Hits(_ context.Context, key string, now time.Time, window time.Duration) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := now.Add(-window)
	n := 0
	for _, t := range m.hits[key] {
		if t.After(cutoff) {
			n++
		}
	}
	return n, nil
}

func (m *MemoryEphemeral) Hit(_ context.Context, key string, now time.Time, window time.Duration, max int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep(now)
	list := within(m.hits[key], now, window)
	if len(list) >= max {
		m.hits[key] = list
		return false, nil
	}
	m.hits[key] = append(list, now)
	return true, nil
}

func (m *MemoryEphemeral) Clear(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.values, key)
	delete(m.hits, key)
	return nil
}

// Unhit gives back key's latest hit (HitReleaser).
func (m *MemoryEphemeral) Unhit(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n := len(m.hits[key]); n > 0 {
		m.hits[key] = m.hits[key][:n-1]
	}
	return nil
}

// ephemeralUse is what each of passgate's short-lived parts holds: the store, and where a
// failure is logged. New fills it in once the options have run.
type ephemeralUse struct {
	store EphemeralStore
	log   *slog.Logger
}

func (e *ephemeralUse) failed(op string, err error) {
	if e.log != nil {
		e.log.Error("passgate: ephemeral store", "op", op, "err", err)
	}
}

// noLimit is a max for Hit that always counts.
const noLimit = int(^uint(0) >> 1)
