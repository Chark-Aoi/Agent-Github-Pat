package main

import (
	"crypto/rand"
	"math/big"
	"strings"
	"sync"
)

// memoryTokenDecoyCount is the number of token-shaped fakes kept beside the
// real GitHub token whenever a process decrypts the vault. They are only
// memory obfuscation: every GitHub request, vault unlock and -k release still
// uses the active real credential alone.
const memoryTokenDecoyCount = 12

// memoryCredential is the one type used for the real token and for every fake
// token in the pool. Each entry carries the same kind of metadata and is
// removed through the same wipe function.
type memoryCredential struct {
	token       []byte
	shape       string
	tokenType   string
	login       string
	scopes      string
	accountHash string
	fp          string
}

func (c *memoryCredential) value() string { return string(c.token) }

func wipeMemoryCredential(c *memoryCredential) {
	clear(c.token)
	*c = memoryCredential{}
}

type memoryTokenPool struct {
	mu          sync.Mutex
	installed   bool
	locked      bool
	credentials []memoryCredential
	active      int
	realFp      string
	realType    string
	realLogin   string
	realScopes  string
	realHash    string
}

var liveMemoryTokens memoryTokenPool

func classicTokenPrefix(token string) string {
	for _, prefix := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"} {
		if strings.HasPrefix(token, prefix) {
			return prefix
		}
	}
	return ""
}

func isBase62Byte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
}

// memoryTokenShape is the single shape classifier applied to both the real
// token and every fake, so the pool cannot drift into a different grammar.
func memoryTokenShape(token string) string {
	if strings.HasPrefix(token, approvalKeyPrefix) {
		return "fine-grained"
	}
	if classicTokenPrefix(token) != "" {
		return "classic"
	}
	return "unknown"
}

func newMemoryCredential(token, tokenType, login, scopes, accountHash string) memoryCredential {
	return memoryCredential{
		token:       []byte(token),
		shape:       memoryTokenShape(token),
		tokenType:   tokenType,
		login:       login,
		scopes:      scopes,
		accountHash: accountHash,
		fp:          fingerprint(token),
	}
}

func newFineGrainedLike(real string) (string, error) {
	rest := strings.TrimPrefix(real, approvalKeyPrefix)
	headLen, tailLen := 22, 59
	if i := strings.IndexByte(rest, '_'); i > 0 && i < len(rest)-1 && strings.IndexByte(rest[i+1:], '_') == -1 {
		headLen, tailLen = i, len(rest)-i-1
	}
	if headLen < 2 {
		headLen = 22
	}
	if tailLen < 1 {
		tailLen = 59
	}
	head, err := randomBase62(headLen)
	if err != nil {
		return "", err
	}
	headStart := "11"
	if len(rest) >= 2 && isBase62Byte(rest[0]) && isBase62Byte(rest[1]) {
		headStart = rest[:2]
	}
	head = headStart + head[2:]
	tail, err := randomBase62(tailLen)
	if err != nil {
		return "", err
	}
	return approvalKeyPrefix + head + "_" + tail, nil
}

// newTokenLike makes a different token with the same visible shape as the real
// one: prefix, type, length and (for a fine-grained PAT) the leading pair.
func newTokenLike(real string) (string, error) {
	if strings.HasPrefix(real, approvalKeyPrefix) {
		return newFineGrainedLike(real)
	}
	if prefix := classicTokenPrefix(real); prefix != "" {
		suffixLen := len(real) - len(prefix)
		if suffixLen < 20 {
			suffixLen = 36
		}
		suffix, err := randomBase62(suffixLen)
		if err != nil {
			return "", err
		}
		return prefix + suffix, nil
	}
	return randomBase62(len(real))
}

func randomMemoryIndex(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func buildMemoryCredentials(real, tokenType, login, scopes, accountHash string, locked bool) ([]memoryCredential, int) {
	fakes := make([]memoryCredential, 0, memoryTokenDecoyCount)
	seen := map[string]struct{}{real: {}}
	for attempts := 0; len(fakes) < memoryTokenDecoyCount && attempts < memoryTokenDecoyCount*8; attempts++ {
		fake, err := newTokenLike(real)
		if err != nil {
			break
		}
		if fake == "" {
			continue
		}
		if _, dup := seen[fake]; dup {
			continue
		}
		seen[fake] = struct{}{}
		fakes = append(fakes, newMemoryCredential(fake, tokenType, login, scopes, accountHash))
	}
	if locked {
		return fakes, -1
	}
	realCredential := newMemoryCredential(real, tokenType, login, scopes, accountHash)
	active := randomMemoryIndex(len(fakes) + 1)
	credentials := make([]memoryCredential, 0, len(fakes)+1)
	nextFake := 0
	for i := 0; i < len(fakes)+1; i++ {
		if i == active {
			credentials = append(credentials, realCredential)
			continue
		}
		credentials = append(credentials, fakes[nextFake])
		nextFake++
	}
	return credentials, active
}

func (p *memoryTokenPool) clearLocked() {
	for i := range p.credentials {
		wipeMemoryCredential(&p.credentials[i])
	}
	p.credentials = nil
	p.active = -1
	p.installed = false
	p.locked = false
	p.realFp = ""
	p.realType = ""
	p.realLogin = ""
	p.realScopes = ""
	p.realHash = ""
}

func clearMemoryTokenPool() {
	liveMemoryTokens.mu.Lock()
	defer liveMemoryTokens.mu.Unlock()
	liveMemoryTokens.clearLocked()
}

// installMemoryTokenPool pre-generates the fake tokens when the real token is
// loaded, keeps them for the rest of the process (or until the token changes),
// and drops the real entry from the pool while the vault is locked.
func installMemoryTokenPool(v *vaultFile, p *vaultPayload) {
	if p == nil || p.Token == "" {
		return
	}
	scopes := ""
	if v != nil {
		scopes = v.Meta.Scopes
	}
	realFp := fingerprint(p.Token)

	pool := &liveMemoryTokens
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if pool.installed && pool.locked == p.Locked && pool.realFp == realFp &&
		pool.realType == p.TokenType && pool.realLogin == p.Login &&
		pool.realScopes == scopes && pool.realHash == p.AccountHash {
		return
	}

	credentials, active := buildMemoryCredentials(p.Token, p.TokenType, p.Login, scopes, p.AccountHash, p.Locked)
	pool.clearLocked()
	pool.credentials = credentials
	pool.active = active
	pool.installed = true
	pool.locked = p.Locked
	pool.realFp = realFp
	pool.realType = p.TokenType
	pool.realLogin = p.Login
	pool.realScopes = scopes
	pool.realHash = p.AccountHash
}

// realMemoryToken returns only the active entry. Fake entries have no path
// into authentication, unlock or approval release.
func realMemoryToken() (string, bool) {
	pool := &liveMemoryTokens
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if !pool.installed || pool.locked || pool.active < 0 || pool.active >= len(pool.credentials) {
		return "", false
	}
	return pool.credentials[pool.active].value(), true
}
