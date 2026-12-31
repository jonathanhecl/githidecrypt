package crypto

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode"
)

const (
	// MinNewPassphraseEntropyBits is the minimum estimated entropy (in bits) accepted
	// for a newly created or rotated passphrase. It is intentionally high because
	// the passphrase is the weakest link when the encrypted remote is exfiltrated
	// and guesses are only bounded by Argon2id cost.
	MinNewPassphraseEntropyBits = 70
	// MinNewPassphraseDistinctChars rejects passphrases that repeat a tiny alphabet.
	MinNewPassphraseDistinctChars = 5
)

// ErrWeakPassphrase is wrapped by ValidateNewPassphrase errors so callers can
// classify passphrase policy failures with errors.Is.
var ErrWeakPassphrase = errors.New("crypto: weak passphrase")

// commonWeakPasswords holds lowercased base words/patterns that appear in public
// breached-password lists. Entries are matched against the whole passphrase after
// normalization (strip symbols, fold leet substitutions, strip trailing digits).
var commonWeakPasswords = map[string]struct{}{
	"abc":                       {},
	"abcd":                      {},
	"abcdef":                    {},
	"abcdefg":                   {},
	"abcdefgh":                  {},
	"admin":                     {},
	"administrator":             {},
	"asdf":                      {},
	"asdfgh":                    {},
	"asdfghjkl":                 {},
	"baseball":                  {},
	"batman":                    {},
	"bitbucket":                 {},
	"changeme":                  {},
	"correcthorsebatterystaple": {},
	"default":                   {},
	"demo":                      {},
	"dragon":                    {},
	"football":                  {},
	"freedom":                   {},
	"git":                       {},
	"github":                    {},
	"githidecrypt":              {},
	"gitlab":                    {},
	"guest":                     {},
	"hello":                     {},
	"hockey":                    {},
	"iloveyou":                  {},
	"letmein":                   {},
	"login":                     {},
	"master":                    {},
	"monkey":                    {},
	"pass":                      {},
	"passphrase":                {},
	"passwd":                    {},
	"password":                  {},
	"princess":                  {},
	"qwerty":                    {},
	"qwertyuiop":                {},
	"recovery":                  {},
	"root":                      {},
	"secret":                    {},
	"shadow":                    {},
	"soccer":                    {},
	"starwars":                  {},
	"sunshine":                  {},
	"superman":                  {},
	"test":                      {},
	"testing":                   {},
	"trustno":                   {},
	"welcome":                   {},
	"whatever":                  {},
	"zxcvbn":                    {},
	"zxcvbnm":                   {},
}

// ValidateNewPassphrase enforces the passphrase policy for newly created or
// rotated vault secrets. It must only be applied when a passphrase is being
// chosen; existing vaults may still be unlocked with older weaker passphrases.
func ValidateNewPassphrase(pw []byte) error {
	if len(pw) == 0 {
		return fmt.Errorf("%w: passphrase must not be empty", ErrWeakPassphrase)
	}
	if len(pw) < MinInteractivePasswordLen {
		return fmt.Errorf("%w: passphrase must be at least %d characters", ErrWeakPassphrase, MinInteractivePasswordLen)
	}
	if isCommonWeakPassphrase(pw) {
		return fmt.Errorf("%w: passphrase is a commonly used password; choose a unique passphrase", ErrWeakPassphrase)
	}
	if distinctRuneCount(pw) < MinNewPassphraseDistinctChars {
		return fmt.Errorf("%w: passphrase uses too few distinct characters (need at least %d)", ErrWeakPassphrase, MinNewPassphraseDistinctChars)
	}
	if bits := EstimatePassphraseEntropyBits(pw); bits < MinNewPassphraseEntropyBits {
		return fmt.Errorf("%w: estimated strength ~%d bits, need at least %d bits; use a longer passphrase (16+ characters) or mix upper/lowercase, digits and symbols", ErrWeakPassphrase, bits, MinNewPassphraseEntropyBits)
	}
	return nil
}

// EstimatePassphraseEntropyBits returns a conservative lower-bound estimate of
// passphrase entropy in bits. It accounts for character-class pool size, run
// collapsing (repeated characters), sequential/keyboard walks, and exact
// periodic repetition of a shorter block.
func EstimatePassphraseEntropyBits(pw []byte) int {
	runes := []rune(string(pw))
	if len(runes) == 0 {
		return 0
	}

	var hasLower, hasUpper, hasDigit, hasOther bool
	for _, r := range runes {
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasOther = true
		}
	}
	pool := 0
	if hasLower {
		pool += 26
	}
	if hasUpper {
		pool += 26
	}
	if hasDigit {
		pool += 10
	}
	if hasOther {
		pool += 33
	}
	if pool == 0 {
		return 0
	}

	effLen := float64(len(runes))
	if excess := repeatedCharExcess(runes); excess > 0 {
		effLen -= float64(excess)
	}
	if excess := sequenceExcess(runes); excess > 0 {
		effLen -= float64(excess)
	}
	if period := minimalPeriod(runes); period < len(runes) && float64(period) < effLen {
		effLen = float64(period)
	}
	if effLen < 1 {
		effLen = 1
	}

	bits := effLen * math.Log2(float64(pool))
	if bits < 0 {
		return 0
	}
	return int(bits)
}

func distinctRuneCount(pw []byte) int {
	seen := make(map[rune]struct{}, len(pw))
	for _, r := range string(pw) {
		seen[r] = struct{}{}
	}
	return len(seen)
}

// repeatedCharExcess counts how many characters are redundant repetitions of the
// immediately preceding character ("aaabbb" -> 3 excess chars).
func repeatedCharExcess(runes []rune) int {
	excess := 0
	for i := 1; i < len(runes); i++ {
		if runes[i] == runes[i-1] {
			excess++
		}
	}
	return excess
}

// sequenceExcess counts characters that are part of monotonic runs of length 3+
// in alphabetic/digit order ("abcdef", "4321") or on keyboard rows ("qwerty",
// "asdfg"). For each run only 2 characters are counted as high-entropy.
func sequenceExcess(runes []rune) int {
	excess := runSequenceExcess(runes, alphanumericSequenceDelta)
	excess += runSequenceExcess(runes, keyboardSequenceDelta)
	return excess
}

func runSequenceExcess(runes []rune, delta func(a, b rune) int) int {
	excess := 0
	i := 0
	for i < len(runes)-1 {
		d := delta(runes[i], runes[i+1])
		if d == 0 {
			i++
			continue
		}
		j := i + 1
		for j < len(runes)-1 && delta(runes[j], runes[j+1]) == d {
			j++
		}
		if length := j - i + 1; length >= 3 {
			excess += length - 2
		}
		i = j
	}
	return excess
}

func alphanumericSequenceDelta(a, b rune) int {
	la, lb := unicode.ToLower(a), unicode.ToLower(b)
	switch {
	case unicode.IsLetter(la) && unicode.IsLetter(lb):
		return runeDelta(la, lb)
	case unicode.IsDigit(a) && unicode.IsDigit(b):
		return runeDelta(a, b)
	default:
		return 0
	}
}

func runeDelta(a, b rune) int {
	switch {
	case b-a == 1:
		return 1
	case a-b == 1:
		return -1
	default:
		return 0
	}
}

const keyboardRows = "qwertyuiop|asdfghjkl|zxcvbnm"

func keyboardSequenceDelta(a, b rune) int {
	ra, rb := keyboardPos(unicode.ToLower(a)), keyboardPos(unicode.ToLower(b))
	if ra.row < 0 || rb.row < 0 || ra.row != rb.row {
		return 0
	}
	switch {
	case rb.pos-ra.pos == 1:
		return 1
	case ra.pos-rb.pos == 1:
		return -1
	default:
		return 0
	}
}

type keyPos struct {
	row int
	pos int
}

func keyboardPos(r rune) keyPos {
	row := 0
	pos := 0
	for _, kr := range keyboardRows {
		switch kr {
		case '|':
			row++
			pos = 0
		default:
			if kr == r {
				return keyPos{row: row, pos: pos}
			}
			pos++
		}
	}
	return keyPos{row: -1, pos: -1}
}

// minimalPeriod returns the length of the shortest block whose repetition yields
// the whole passphrase, or len(runes) if the passphrase is not periodic.
func minimalPeriod(runes []rune) int {
	for p := 1; p <= len(runes)/2; p++ {
		ok := true
		for i := p; i < len(runes); i++ {
			if runes[i] != runes[i%p] {
				ok = false
				break
			}
		}
		if ok {
			return p
		}
	}
	return len(runes)
}

func isCommonWeakPassphrase(pw []byte) bool {
	raw := strings.ToLower(string(pw))
	// Strip trailing digits/symbols before leet folding so suffixes like "!2024"
	// do not hide base words ("P@ssw0rd!2024" -> "p@ssw0rd" -> "password").
	stripped := strings.TrimRightFunc(raw, func(r rune) bool { return !unicode.IsLetter(r) })
	folded := leetFold(raw)
	foldedStripped := leetFold(stripped)
	for _, candidate := range []string{
		raw,
		keepAlnum(raw),
		stripped,
		keepAlnum(stripped),
		folded,
		keepAlnum(folded),
		foldedStripped,
		keepAlnum(foldedStripped),
	} {
		if candidate == "" {
			continue
		}
		if _, ok := commonWeakPasswords[candidate]; ok {
			return true
		}
		trimmed := strings.TrimRight(candidate, "0123456789")
		if trimmed != "" {
			if _, ok := commonWeakPasswords[trimmed]; ok {
				return true
			}
		}
	}
	return false
}

func leetFold(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '0':
			return 'o'
		case '1':
			return 'i'
		case '3':
			return 'e'
		case '4':
			return 'a'
		case '5':
			return 's'
		case '7':
			return 't'
		case '8':
			return 'b'
		case '@':
			return 'a'
		case '$':
			return 's'
		case '!':
			return 'i'
		default:
			return r
		}
	}, s)
}

func keepAlnum(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, s)
}
