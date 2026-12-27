package subscriptions

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/nd4y/syn443-control-plane/internal/egress"
)

const projectionLimit = min(8<<20, MaxBytes)

// Capture the host span before checking it. An unsafe address for a pinned
// exit must not disappear as an unrelated line beside a valid duplicate.
var projectionLine = regexp.MustCompile(`^vless://[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}@([^:/?#@]+):([1-9][0-9]{0,4})[/?#][!-~]+$`)
var projectionLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var projectionTLD = regexp.MustCompile(`^[a-z]{2,63}$`)
var projection6to4Relay = netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 88, 99, 0}), 24)

func projectionHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Is4() && egress.PublicIP(ip) && !projection6to4Relay.Contains(ip)
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 || !projectionTLD.MatchString(labels[len(labels)-1]) {
		return false
	}
	for _, label := range labels {
		if !projectionLabel.MatchString(label) {
			return false
		}
	}
	switch labels[len(labels)-1] {
	case "localhost", "local", "internal", "lan", "home", "corp", "private", "localdomain", "arpa", "onion", "test", "invalid", "alt":
		return false
	}
	switch strings.Join(labels[len(labels)-2:], ".") {
	case "example.com", "example.net", "example.org":
		return false
	}
	return true
}

// Base64 accepts CR and LF even in strict mode. Pick one alphabet and one
// padding rule for the entire input, rejecting mixed or noncanonical forms.
func decodeProjection(body []byte) ([]byte, error) {
	encoding := base64.StdEncoding
	if bytes.IndexAny(body, "-_") >= 0 {
		encoding = base64.URLEncoding
	}
	if bytes.IndexByte(body, '=') < 0 {
		encoding = encoding.WithPadding(base64.NoPadding)
	}
	decoded := make([]byte, encoding.DecodedLen(len(body)))
	n, err := encoding.Strict().Decode(decoded, body)
	if err != nil || n == 0 || !utf8.Valid(decoded[:n]) {
		clear(decoded)
		return nil, ErrInvalid
	}
	return decoded[:n], nil
}

// ProjectAddresses returns only the server names of the pinned VLESS exits,
// in authorization order. The caller supplies the pins from trusted policy.
// Neither the provider text nor this projection is an executable profile.
func ProjectAddresses(body []byte, expected []string) ([]byte, error) {
	if len(body) == 0 || len(body) > projectionLimit || !utf8.Valid(body) || len(expected) < 1 || len(expected) > 64 {
		return nil, ErrInvalid
	}
	type exit struct {
		Key    string `json:"key"`
		Server string `json:"server"`
	}
	exits := make([]exit, len(expected))
	wanted := make(map[[sha256.Size]byte]int, len(expected))
	for i, key := range expected {
		var pin [sha256.Size]byte
		if len(key) != 2*sha256.Size || strings.ToLower(key) != key {
			return nil, ErrInvalid
		}
		if _, err := hex.Decode(pin[:], []byte(key)); err != nil {
			return nil, ErrInvalid
		}
		if _, exists := wanted[pin]; exists {
			return nil, ErrInvalid
		}
		wanted[pin] = i
		exits[i].Key = key
	}
	// A literal colon cannot occur in either base64 alphabet.
	if !bytes.Contains(body, []byte("vless://")) {
		decoded, err := decodeProjection(body)
		if err != nil {
			return nil, err
		}
		defer clear(decoded)
		body = decoded
	}
	missing := len(expected)
	for len(body) > 0 {
		line := body
		if end := bytes.IndexAny(body, "\r\n"); end >= 0 {
			line, body = body[:end], body[end+1:]
		} else {
			body = nil
		}
		if !bytes.HasPrefix(line, []byte("vless://")) {
			continue
		}
		match := projectionLine.FindSubmatchIndex(line)
		if match == nil {
			continue
		}
		// Preserve every other byte, including escapes, case, query order
		// and fragment. URL parsers could silently change the approved key.
		start, end := match[2], match[3]
		hash := sha256.New()
		hash.Write(line[:start])
		hash.Write([]byte("_"))
		hash.Write(line[end:])
		key := [sha256.Size]byte(hash.Sum(nil))
		index, ok := wanted[key]
		if !ok {
			continue
		}
		port, err := strconv.Atoi(string(line[match[4]:match[5]]))
		if exits[index].Server != "" || err != nil || port > 65535 || end-start > 253 {
			return nil, ErrInvalid
		}
		host := string(line[start:end])
		if !projectionHost(host) {
			return nil, ErrInvalid
		}
		exits[index].Server = host
		missing--
	}
	if missing != 0 {
		return nil, ErrInvalid
	}
	return json.Marshal(struct {
		Version int    `json:"version"`
		Exits   []exit `json:"exits"`
	}{1, exits})
}
