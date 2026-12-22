package subscriptions

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/nd4y/syn443-control-plane/internal/overlay/binding"
)

var uuid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func object(v any) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return nil, ErrInvalid
	}
	return m, nil
}
func only(m map[string]any, keys string) error {
	allowed := strings.Fields(keys)
	for k := range m {
		found := false
		for _, a := range allowed {
			if k == a {
				found = true
				break
			}
		}
		if !found {
			return ErrField
		}
	}
	return nil
}
func text(m map[string]any, k string, max int, required bool) (string, error) {
	v, ok := m[k]
	if !ok {
		if required {
			return "", ErrInvalid
		}
		return "", nil
	}
	s, ok := v.(string)
	if !ok || len(s) > max || required && s == "" || strings.IndexFunc(s, func(r rune) bool { return r == 0 || r == '\r' || r == '\n' }) >= 0 {
		return "", ErrInvalid
	}
	return s, nil
}
func stringsValue(v any, max int) bool {
	s, ok := v.(string)
	if ok {
		return len(s) > 0 && len(s) <= max && !strings.ContainsRune(s, 0)
	}
	a, ok := v.([]any)
	if !ok || len(a) < 1 || len(a) > 16 {
		return false
	}
	for _, x := range a {
		if _, ok := x.(string); !ok || !stringsValue(x, max) {
			return false
		}
	}
	return true
}

// A leading slash alone can be part of a base64 line. Reject explicit
// references without resolving a path or rewriting any inline material.
var materialReference = regexp.MustCompile(`(?i)^(?:file:|[a-z][a-z0-9+.-]*://|[a-z]:[/\\]|\\\\|(?:~|\.\.?)[/\\])`)

func validateInlineMaterial(value any) error {
	if !stringsValue(value, 65536) {
		return ErrInvalid
	}
	parts, ok := value.([]any)
	if !ok {
		parts = []any{value}
	}
	for _, part := range parts {
		for _, line := range strings.FieldsFunc(part.(string), func(r rune) bool { return r == '\r' || r == '\n' }) {
			s := strings.TrimSpace(line)
			if materialReference.MatchString(s) ||
				(strings.ContainsAny(s, "/\\") && strings.ContainsAny(s, "._-")) {
				return ErrField
			}
		}
	}
	return nil
}

// Match the SSH engine's one-line host pin check without normalizing the
// original bytes or restricting multiline private keys and certificates.
func validSSHHostPins(value any) bool {
	keys, ok := value.([]any)
	if !ok {
		keys = []any{value}
	}
	if len(keys) < 1 || len(keys) > 16 {
		return false
	}
	for _, key := range keys {
		pin, ok := key.(string)
		line := strings.TrimSpace(pin)
		if !ok || len(pin) > 8192 || line == "" || strings.ContainsAny(line, "\x00\r\n") {
			return false
		}
	}
	return true
}

func jsonEscapeUnit(raw []byte) (rune, bool) {
	if len(raw) < 6 || raw[0] != '\\' || raw[1] != 'u' {
		return 0, false
	}
	n, err := strconv.ParseUint(string(raw[2:6]), 16, 16)
	return rune(n), err == nil
}

// encoding/json replaces isolated UTF-16 surrogates with U+FFFD. Check the
// wire escapes before decoding keys or values so distinct credentials cannot
// collapse into the same profile. The decoder still enforces JSON syntax.
func validJSONScalarEscapes(raw []byte) bool {
	for len(raw) > 0 {
		i := bytes.IndexByte(raw, '\\')
		if i < 0 {
			return true
		}
		raw = raw[i:]
		if len(raw) >= 2 && raw[1] != 'u' {
			raw = raw[2:] // Skip the whole escape, including a literal backslash.
			continue
		}
		first, ok := jsonEscapeUnit(raw)
		if !ok {
			return false
		}
		raw = raw[6:]
		if utf16.IsSurrogate(first) {
			second, ok := jsonEscapeUnit(raw)
			if !ok || utf16.DecodeRune(first, second) == utf8.RuneError {
				return false
			}
			raw = raw[6:]
		}
	}
	return true
}

// DecodeJSON checks ignored metadata as well, without losing duplicate keys.
func DecodeJSON(raw []byte) (any, error) {
	if len(raw) == 0 || len(raw) > MaxBytes || !utf8.Valid(raw) || !validJSONScalarEscapes(raw) {
		return nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	nodes := 0
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		nodes++
		if depth > 24 || nodes > 200000 {
			return nil, ErrInvalid
		}
		t, e := d.Token()
		if e != nil {
			return nil, ErrInvalid
		}
		switch x := t.(type) {
		case json.Delim:
			if x == '{' {
				m := map[string]any{}
				for d.More() {
					k, e := d.Token()
					s, ok := k.(string)
					if e != nil || !ok || len(s) > 256 || len(m) >= 256 {
						return nil, ErrInvalid
					}
					if _, ok = m[s]; ok {
						return nil, ErrInvalid
					}
					v, e := read(depth + 1)
					if e != nil {
						return nil, e
					}
					m[s] = v
				}
				end, e := d.Token()
				if e != nil || end != json.Delim('}') {
					return nil, ErrInvalid
				}
				return m, nil
			}
			if x == '[' {
				a := []any{}
				for d.More() {
					if len(a) >= MaxProfiles {
						return nil, ErrInvalid
					}
					v, e := read(depth + 1)
					if e != nil {
						return nil, e
					}
					a = append(a, v)
				}
				end, e := d.Token()
				if e != nil || end != json.Delim(']') {
					return nil, ErrInvalid
				}
				return a, nil
			}
			return nil, ErrInvalid
		case string:
			if len(x) > 65536 || strings.ContainsRune(x, 0) {
				return nil, ErrInvalid
			}
		case json.Number:
			n, e := x.Float64()
			if e != nil || math.IsInf(n, 0) || math.IsNaN(n) {
				return nil, ErrInvalid
			}
		}
		return t, nil
	}
	v, e := read(0)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, ErrInvalid
	}
	return v, nil
}

// Import is all-or-nothing. Routing, listeners and imported groups are never
// promoted from an untrusted full configuration into the effective policy.
func Import(source string, salt []byte, format string, raw []byte) ([]Profile, error) {
	if !sourceID.MatchString(source) || len(salt) != 32 || len(raw) == 0 || len(raw) > MaxBytes || !utf8.Valid(raw) {
		return nil, ErrInvalid
	}
	if format == "mihomo" {
		var e error
		raw, e = fromMihomo(raw)
		if e != nil {
			return nil, e
		}
		format = "singbox"
	}
	if format == "base64" {
		var e error
		compact := strings.Join(strings.Fields(string(raw)), "")
		raw, e = base64.StdEncoding.Strict().DecodeString(compact)
		if e != nil {
			raw, e = base64.RawStdEncoding.Strict().DecodeString(compact)
		}
		if e != nil || len(raw) == 0 || len(raw) > MaxBytes || !utf8.Valid(raw) {
			return nil, ErrInvalid
		}
		format = "uri"
	}
	var out []map[string]any
	if format == "uri" {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if len(out) >= MaxProfiles {
				return nil, ErrInvalid
			}
			m, e := parseURI(line)
			if e != nil {
				return nil, e
			}
			out = append(out, m)
		}
	} else {
		v, e := DecodeJSON(raw)
		if e != nil {
			return nil, e
		}
		m, e := object(v)
		if e != nil {
			return nil, e
		}
		a, ok := m["outbounds"].([]any)
		if !ok {
			return nil, ErrInvalid
		}
		// Check source metadata separately. Routing-only outbounds are
		// discarded below and cannot contribute fields to a saved profile.
		delete(m, "outbounds")
		if binding.ContainsLocalHoldField(m) {
			return nil, ErrInvalid
		}
		for _, v := range a {
			m, e := object(v)
			if e != nil {
				return nil, e
			}
			if format == "xray" {
				m, e = fromXray(m)
				if e != nil {
					return nil, e
				}
				if m == nil {
					continue
				}
			} else if format == "singbox" {
				kind, _ := m["type"].(string)
				if kind == "direct" || kind == "block" || kind == "dns" || kind == "selector" || kind == "urltest" {
					continue
				}
				if transport, ok := m["transport"].(map[string]any); ok && transport["type"] == "xhttp" {
					if value, exists := transport["xmux"]; exists {
						transport["xmux"], e = normalizeXMux(value, xmuxSingBox)
						if e != nil {
							return nil, e
						}
					}
				}
			} else {
				return nil, ErrUnsupported
			}
			if binding.ContainsLocalHoldField(v) {
				return nil, ErrInvalid
			}
			out = append(out, m)
		}
	}
	if len(out) == 0 || len(out) > MaxProfiles {
		return nil, ErrInvalid
	}
	result := make([]Profile, 0, len(out))
	seen := map[string]bool{}
	for _, m := range out {
		if e := ValidateOutbound(m); e != nil {
			return nil, e
		}
		name, e := text(m, "tag", 256, false)
		if e != nil {
			return nil, e
		}
		delete(m, "tag")
		canonical, e := json.Marshal(m)
		if e != nil {
			return nil, ErrInvalid
		}
		id, e := profileID(source, salt, canonical)
		if e != nil {
			return nil, e
		}
		if seen[id] {
			return nil, ErrAmbiguous
		}
		seen[id] = true
		if name == "" {
			name = m["type"].(string)
		}
		m["tag"] = id
		b, _ := json.Marshal(m)
		result = append(result, Profile{ID: id, Name: name, Kind: m["type"].(string), Outbound: b})
	}
	return result, nil
}

func port(v any) bool {
	n, ok := v.(json.Number)
	if !ok {
		return false
	}
	i, e := n.Int64()
	return e == nil && i >= 1 && i <= 65535
}
func host(s string) bool {
	return len(s) > 0 && len(s) <= 253 && strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) < 0 && !strings.ContainsAny(s, " /\\\t\r\n\x00") && (net.ParseIP(s) != nil || !strings.Contains(s, ":"))
}
func ValidateOutbound(m map[string]any) error {
	kind, e := text(m, "type", 16, true)
	if e != nil {
		return e
	}
	fields := "type tag server server_port"
	switch kind {
	case "http":
		fields += " username password tls"
	case "socks":
		fields += " username password version"
	case "vless":
		fields += " uuid flow encryption packet_encoding network tls transport"
	case "ssh":
		fields += " user password private_key private_key_passphrase host_key host_key_algorithms client_version"
	default:
		return ErrProtocol
	}
	if e = only(m, fields); e != nil {
		return e
	}
	server, e := text(m, "server", 253, true)
	if e != nil || !host(server) || !port(m["server_port"]) {
		return ErrInvalid
	}
	for _, key := range []string{"tag", "username", "password", "user", "flow", "encryption", "packet_encoding", "network", "version", "client_version", "private_key_passphrase"} {
		if _, e = text(m, key, 8192, false); e != nil {
			return e
		}
	}
	if kind == "vless" {
		id, e := text(m, "uuid", 36, true)
		if e != nil || !uuid.MatchString(id) {
			return ErrInvalid
		}
		if f, _ := m["flow"].(string); f != "" && f != "xtls-rprx-vision" {
			return ErrField
		}
		if n, present := m["network"]; present && n != "tcp" && n != "udp" {
			return ErrField
		}
		if p, _ := m["packet_encoding"].(string); p != "" && p != "xudp" && p != "packetaddr" {
			return ErrField
		}
	}
	if kind == "socks" {
		if s, _ := m["version"].(string); s != "" && s != "5" && s != "4" && s != "4a" {
			return ErrField
		}
	}
	if kind == "ssh" {
		if _, e = text(m, "user", 256, true); e != nil {
			return e
		}
		if !validSSHHostPins(m["host_key"]) {
			return ErrInvalid
		}
		if key, ok := m["private_key"]; ok {
			if err := validateInlineMaterial(key); err != nil {
				return err
			}
		} else if p, _ := m["password"].(string); p == "" {
			return ErrInvalid
		}
		if v, ok := m["host_key_algorithms"]; ok && !stringsValue(v, 65536) {
			return ErrInvalid
		}
	}
	if v, ok := m["tls"]; ok {
		t, e := object(v)
		if e != nil {
			return e
		}
		if e = validateTLS(t); e != nil {
			return e
		}
	}
	if v, ok := m["transport"]; ok {
		t, e := object(v)
		if e != nil {
			return e
		}
		if e = validateTransport(t); e != nil {
			return e
		}
	}
	return nil
}
func validateTLS(t map[string]any) error {
	if e := only(t, "enabled server_name insecure alpn utls reality min_version max_version certificate"); e != nil {
		return e
	}
	if v, ok := t["enabled"].(bool); !ok || !v {
		return ErrInvalid
	}
	for _, key := range []string{"server_name", "min_version", "max_version"} {
		if _, e := text(t, key, 253, false); e != nil {
			return e
		}
	}
	if v, ok := t["insecure"]; ok {
		b, ok := v.(bool)
		if !ok {
			return ErrInvalid
		}
		if b {
			return ErrField
		}
	}
	if v, ok := t["alpn"]; ok && !stringsValue(v, 65536) {
		return ErrInvalid
	}
	if v, ok := t["certificate"]; ok {
		if err := validateInlineMaterial(v); err != nil {
			return err
		}
	}
	if v, ok := t["utls"]; ok {
		m, e := object(v)
		if e != nil {
			return e
		}
		if e = only(m, "enabled fingerprint"); e != nil {
			return e
		}
		if enabled, ok := m["enabled"].(bool); !ok || !enabled {
			return ErrInvalid
		}
		if _, e = text(m, "fingerprint", 64, true); e != nil {
			return e
		}
	}
	if v, ok := t["reality"]; ok {
		m, e := object(v)
		if e != nil {
			return e
		}
		if e = only(m, "enabled public_key short_id"); e != nil {
			return e
		}
		if enabled, ok := m["enabled"].(bool); !ok || !enabled {
			return ErrInvalid
		}
		key, e := text(m, "public_key", 64, true)
		raw, err := base64.RawURLEncoding.Strict().DecodeString(key)
		if e != nil || err != nil || len(raw) != 32 {
			return ErrInvalid
		}
		s, e := text(m, "short_id", 16, false)
		if e != nil || len(s)%2 != 0 || strings.Trim(s, "0123456789abcdefABCDEF") != "" {
			return ErrInvalid
		}
	}
	return nil
}
func validateTransport(m map[string]any) error {
	kind, e := text(m, "type", 16, true)
	if e != nil {
		return e
	}
	fields := "type"
	switch kind {
	case "ws":
		fields += " path headers max_early_data early_data_header_name"
	case "grpc":
		fields += " service_name"
	case "xhttp":
		fields += " host path mode headers xmux"
	default:
		return ErrField
	}
	if e = only(m, fields); e != nil {
		return e
	}
	for _, key := range []string{"path", "host", "mode", "service_name", "early_data_header_name"} {
		if _, e = text(m, key, 4096, false); e != nil {
			return e
		}
	}
	if v, ok := m["headers"]; ok {
		h, e := object(v)
		if e != nil || len(h) > 32 {
			return ErrInvalid
		}
		for k, v := range h {
			if len(k) == 0 || len(k) > 128 || binding.IsRestrictedDetour(k) || binding.IsDirectReturnIPv4(k) || binding.IsLocalHoldField(k) ||
				strings.ContainsAny(k, "\r\n\x00:") {
				return ErrInvalid
			}
			if !stringsValue(v, 4096) {
				return ErrInvalid
			}
			b, _ := json.Marshal(v)
			if bytes.Contains(b, []byte(`\r`)) || bytes.Contains(b, []byte(`\n`)) {
				return ErrInvalid
			}
		}
	}
	if v, ok := m["max_early_data"]; ok {
		n, ok := v.(json.Number)
		if !ok {
			return ErrInvalid
		}
		i, e := n.Int64()
		if e != nil || i < 0 || i > 65536 {
			return ErrInvalid
		}
	}
	if kind == "xhttp" {
		mode, _ := m["mode"].(string)
		if mode != "" && mode != "auto" && mode != "packet-up" && mode != "stream-up" && mode != "stream-one" {
			return ErrField
		}
		if value, exists := m["xmux"]; exists {
			if _, err := normalizeXMux(value, xmuxCanonical); err != nil {
				return err
			}
		}
	}
	return nil
}
func parseURI(raw string) (map[string]any, error) {
	if len(raw) > 8192 || strings.ContainsAny(raw, "\r\n\x00") {
		return nil, ErrInvalid
	}
	u, e := url.Parse(raw)
	if e != nil || u.Opaque != "" || u.Hostname() == "" || u.Path != "" && u.Path != "/" {
		return nil, ErrInvalid
	}
	kind := u.Scheme
	if kind == "https" {
		kind = "http"
	}
	if kind == "socks5" || kind == "socks4" || kind == "socks4a" {
		kind = "socks"
	}
	if kind != "http" && kind != "socks" && kind != "vless" && kind != "ssh" {
		return nil, ErrProtocol
	}
	p := u.Port()
	if p == "" {
		switch u.Scheme {
		case "http":
			p = "80"
		case "https":
			p = "443"
		case "ssh":
			p = "22"
		default:
			return nil, ErrInvalid
		}
	}
	n, e := strconv.Atoi(p)
	if e != nil || n < 1 || n > 65535 {
		return nil, ErrInvalid
	}
	m := map[string]any{"type": kind, "server": u.Hostname(), "server_port": json.Number(p)}
	if !utf8.ValidString(u.Fragment) {
		return nil, ErrInvalid
	}
	if u.Fragment != "" {
		m["tag"] = u.Fragment
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return nil, ErrInvalid
	}
	for k, v := range q {
		if len(v) != 1 || !utf8.ValidString(k) || !utf8.ValidString(v[0]) {
			return nil, ErrInvalid
		}
	}
	allowed := ""
	switch kind {
	case "vless":
		allowed = "security sni alpn fp pbk sid type host path serviceName mode flow encryption packetEncoding extra"
	case "ssh":
		allowed = "hostKey privateKey privateKeyPassphrase"
	}
	for k := range q {
		found := false
		for _, a := range strings.Fields(allowed) {
			if k == a {
				found = true
			}
		}
		if !found {
			return nil, ErrField
		}
	}
	if u.User != nil {
		user := u.User.Username()
		password, has := u.User.Password()
		// Percent decoding can introduce invalid bytes into an ASCII URI.
		// Reject them before JSON serialization can collapse distinct accounts.
		if !utf8.ValidString(user) || !utf8.ValidString(password) {
			return nil, ErrInvalid
		}
		if kind == "vless" {
			if has {
				return nil, ErrInvalid
			}
			m["uuid"] = user
		} else if kind == "ssh" {
			m["user"] = user
			if has {
				m["password"] = password
			}
		} else {
			m["username"] = user
			if has {
				m["password"] = password
			}
		}
	}
	if kind == "socks" {
		switch u.Scheme {
		case "socks4":
			m["version"] = "4"
		case "socks4a":
			m["version"] = "4a"
		default:
			m["version"] = "5"
		}
	}
	if kind == "ssh" {
		for key, target := range map[string]string{"hostKey": "host_key", "privateKey": "private_key", "privateKeyPassphrase": "private_key_passphrase"} {
			if !q.Has(key) {
				continue
			}
			if q.Get(key) == "" {
				return nil, ErrInvalid
			}
			m[target] = q.Get(key)
		}
	}
	security := q.Get("security")
	if u.Scheme == "https" {
		security = "tls"
	}
	if security != "reality" {
		if _, ok := q["pbk"]; ok {
			return nil, ErrField
		}
		if _, ok := q["sid"]; ok {
			return nil, ErrField
		}
	}
	if security != "" && security != "none" {
		if security != "tls" && security != "reality" {
			return nil, ErrField
		}
		tls := map[string]any{"enabled": true}
		if s := q.Get("sni"); s != "" {
			tls["server_name"] = s
		}
		if s := q.Get("alpn"); s != "" {
			items := []any{}
			for _, v := range strings.Split(s, ",") {
				items = append(items, v)
			}
			tls["alpn"] = items
		}
		if s := q.Get("fp"); s != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": s}
		}
		if security == "reality" {
			tls["reality"] = map[string]any{"enabled": true, "public_key": q.Get("pbk"), "short_id": q.Get("sid")}
		}
		m["tls"] = tls
	} else if q.Get("sni") != "" || q.Get("alpn") != "" || q.Get("fp") != "" || q.Get("pbk") != "" || q.Get("sid") != "" {
		return nil, ErrInvalid
	}
	if kind == "vless" {
		for key, target := range map[string]string{"flow": "flow", "encryption": "encryption", "packetEncoding": "packet_encoding"} {
			if s := q.Get(key); s != "" && !(key == "encryption" && s == "none") {
				m[target] = s
			}
		}
		transport := q.Get("type")
		for _, key := range []string{"host", "path", "serviceName", "mode", "extra"} {
			if _, ok := q[key]; !ok {
				continue
			}
			if (key == "host" || key == "path") && (transport == "ws" || transport == "xhttp") {
				continue
			}
			if key == "serviceName" && transport == "grpc" {
				continue
			}
			if (key == "mode" || key == "extra") && transport == "xhttp" {
				continue
			}
			return nil, ErrField
		}
		if transport != "" && transport != "tcp" {
			tr := map[string]any{"type": transport}
			switch transport {
			case "ws":
				if s := q.Get("host"); s != "" {
					tr["headers"] = map[string]any{"Host": s}
				}
				if s := q.Get("path"); s != "" {
					tr["path"] = s
				}
			case "grpc":
				tr["service_name"] = q.Get("serviceName")
			case "xhttp":
				for _, k := range []string{"host", "path", "mode"} {
					if s := q.Get(k); s != "" {
						tr[k] = s
					}
				}
				if extra, exists := q["extra"]; exists {
					decoded, err := DecodeJSON([]byte(extra[0]))
					if err != nil {
						return nil, err
					}
					if err = applyXrayXMux(tr, map[string]any{"extra": decoded}); err != nil {
						return nil, err
					}
				}
			default:
				return nil, ErrField
			}
			m["transport"] = tr
		}
	}
	return m, nil
}
