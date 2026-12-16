// Package automated synchronizes per-tenant connection health. It only
// records bounded, opaque group identifiers and core lifecycle states.
package automated

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
)

const (
	Version     = "internal.core.v1"
	EventName   = "com.aether.r28.automated_censorship_dpi_evasion.v1"
	Path        = "/api/v2/vipro_vpn/automated-censorship-dpi-evasion"
	maxGroups   = 128
	maxClock    = 1<<53 - 1 // exactly representable by JSON clients using doubles
	localCore   = "local-core"
	Unavailable = "UNAVAILABLE"
)

var (
	ErrInvalid     = errors.New("invalid connection update")
	ErrConflict    = errors.New("conflicting request or cursor")
	ErrBusy        = errors.New("connection state capacity reached")
	ErrUnavailable = errors.New("connection state unavailable")
	identifier     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)
)

// A credential binds the source. Clients cannot name a different tenant
// or reporter, transmit profile contents, or set the effective health flags.
type Update struct {
	Version string `json:"version"`
	Group   string `json:"group"`
	Clock   uint64 `json:"clock"`
	State   string `json:"state"`
}

type Entry struct {
	Group                string `json:"group"`
	Source               string `json:"source"`
	Clock                uint64 `json:"clock"`
	State                string `json:"state"`
	Available            bool   `json:"available"`
	DegradedFallbackUsed bool   `json:"degraded_fallback_used"`
}

// Only the core's positive connectivity signal means available. Prefer
// failure over availability when two sources have the same logical time.
var stateOrder = map[string]int{
	"STARTED": 1, "HOT_RELOADING": 2, "STARTING": 3, "WAITING": 4,
	"STOPPING": 5, "STOPPED": 6, "NO_AVAILABLE_PROXIES": 7, Unavailable: 8,
}

func (u Update) entry(source string) (Entry, error) {
	if u.Version != Version || !identifier.MatchString(u.Group) || !identifier.MatchString(source) ||
		u.Clock == 0 || u.Clock > maxClock || stateOrder[u.State] == 0 {
		return Entry{}, ErrInvalid
	}
	return Entry{Group: u.Group, Source: source, Clock: u.Clock, State: u.State,
		Available:            u.State == "STARTED",
		DegradedFallbackUsed: u.State == "NO_AVAILABLE_PROXIES" || u.State == Unavailable,
	}, nil
}

// max under this total order is commutative, associative and idempotent.
func compare(a, b Entry) int {
	return cmp.Or(cmp.Compare(a.Clock, b.Clock), cmp.Compare(stateOrder[a.State], stateOrder[b.State]), cmp.Compare(a.Source, b.Source))
}

type Head struct {
	Revision      uint64 `json:"revision"`
	StateDigest   string `json:"state_digest"`
	AuditChecksum string `json:"audit_checksum"`
}

type Snapshot struct {
	Version string `json:"version"`
	Head
	Groups []Entry `json:"groups"`
}

type Change struct {
	Head
	Previous string `json:"previous"`
	Entry    Entry  `json:"entry"`
}

type Receipt struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Head
}

// Only typed structs, slices and strings are hashed. Field order is fixed.
func checksum(parts ...any) string {
	data, err := json.Marshal(parts)
	if err != nil {
		panic(err) // internal programming error, no user-provided JSON values
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func initial(tenant string) Snapshot {
	groups := []Entry{}
	return Snapshot{Version: Version, Groups: groups, Head: Head{
		StateDigest: checksum(Version, groups), AuditChecksum: checksum(Version, tenant),
	}}
}

func (s Snapshot) index(group string) (int, bool) {
	return slices.BinarySearchFunc(s.Groups, group, func(e Entry, key string) int { return cmp.Compare(e.Group, key) })
}

// merge is copy-on-write. StateDigest converges across different arrival
// orders. The audit chain separately records the actual order of commits.
func (s Snapshot) merge(e Entry) (Snapshot, string, error) {
	i, exists := s.index(e.Group)
	if exists {
		switch compare(e, s.Groups[i]) {
		case -1:
			return s, "superseded", nil
		case 0:
			return s, "unchanged", nil
		}
	} else if e.Group != localCore {
		count := len(s.Groups)
		if _, local := s.index(localCore); local {
			count--
		}
		if count >= maxGroups {
			return s, "", ErrBusy
		}
	}
	groups := slices.Clone(s.Groups)
	if exists {
		groups[i] = e
	} else {
		groups = slices.Insert(groups, i, e)
	}
	next := Snapshot{Version: Version, Groups: groups}
	next.Revision = s.Revision + 1
	next.StateDigest = checksum(Version, groups)
	next.AuditChecksum = checksum(s.AuditChecksum, next.Revision, e, next.StateDigest)
	return next, "applied", nil
}
