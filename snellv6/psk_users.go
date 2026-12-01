package snellv6

import (
	"bytes"
	"context"
	"io"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common/auth"
)

// A Snell client has one PSK setting and sends no user identity in the
// clear, so a server whose users each have their own PSK has to find out
// whose PSK sealed a stream. In default mode it can do so without deriving
// any key: a stream starts with the salt block, which is shaped padding
// determined by the PSK, with only the 16 salt bytes random (see
// shapedWriter: fillPadding(0xffffffff) then writeSaltBlock). Every other
// byte of the block is the same in every stream of that PSK.

// fingerprintLen is the shortest salt block a profile produces (a 16-byte
// salt and at least 16 bytes of padding), so these leading bytes of any
// default-mode stream lie inside its salt block, at least 16 of them fixed.
const fingerprintLen = saltLen + 0x10

// fingerprint is the expected start of a stream sealed with one PSK.
type fingerprint struct {
	expect [fingerprintLen]byte
	// fixed lists the positions in expect that are not salt.
	fixed []uint8
}

func newFingerprint(profile *Profile) *fingerprint {
	block := make([]byte, profile.saltBlockLen)
	profile.fillPadding(0xffffffff, block)
	isSalt := make([]bool, len(block))
	perm := shufflePerm(profile.namespaces.salt, byte(profile.mixRoundsHandshake), len(block))
	for i := range saltLen {
		isSalt[perm[i]] = true
	}
	f := &fingerprint{}
	copy(f.expect[:], block)
	for i := range fingerprintLen {
		if !isSalt[i] {
			f.fixed = append(f.fixed, uint8(i))
		}
	}
	return f
}

func (f *fingerprint) match(head *[fingerprintLen]byte) bool {
	for _, i := range f.fixed {
		if head[i] != f.expect[i] {
			return false
		}
	}
	return true
}

type pskUser[U comparable] struct {
	user        U
	service     *Service
	fingerprint *fingerprint
}

type pskUserSet[U comparable] struct {
	entries []pskUser[U]
	present map[U]struct{}
}

type authenticateFunc = func(context.Context, snell.Request) (context.Context, error)

// identify picks the PSK a new stream is sealed with and how its requests
// are authenticated. Without own-PSK users it is the node PSK and the user
// key, as before, and nothing is read. Otherwise it reads the first
// fingerprintLen bytes and returns a reader that replays them; a stream
// that matches no PSK is rejected before any key derivation.
func (s *MultiService[U]) identify(conn io.Reader) (*Service, authenticateFunc, io.Reader, error) {
	set := s.pskUsers.Load()
	if s.mode != ModeDefault || len(set.entries) == 0 {
		return s.Service, s.authenticate, conn, nil
	}
	var head [fingerprintLen]byte
	_, err := io.ReadFull(conn, head[:])
	if err != nil {
		return nil, nil, nil, err
	}
	upstream := io.MultiReader(bytes.NewReader(head[:]), conn)
	for index := range set.entries {
		entry := &set.entries[index]
		if entry.fingerprint.match(&head) {
			return entry.service, s.pskAuthenticate(entry.user), upstream, nil
		}
	}
	if s.nodeFingerprint != nil && s.nodeFingerprint.match(&head) {
		return s.Service, s.authenticate, upstream, nil
	}
	return nil, nil, nil, snell.ErrBadUserKey
}

// pskAuthenticate authenticates every request of a stream as the user whose
// PSK sealed it, whatever client ID it carries, as long as the user is still
// listed: a reused stream of a removed user gets no new requests.
func (s *MultiService[U]) pskAuthenticate(user U) authenticateFunc {
	return func(ctx context.Context, _ snell.Request) (context.Context, error) {
		if _, loaded := s.pskUsers.Load().present[user]; !loaded {
			return nil, snell.ErrBadUserKey
		}
		return auth.ContextWithUser(ctx, user), nil
	}
}
