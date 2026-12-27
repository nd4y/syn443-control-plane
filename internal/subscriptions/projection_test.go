package subscriptions

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// The same synthetic byte vector is used by the local Android reader.
const (
	projectionPrefix = "vless://" + "01234567-89ab-" + "4def-8123-456789abcdef@"
	projectionSuffix = ":443?security=tls&path=%2Fa#Lab%20X"
	projectionPin    = "35bad21a0a8e9c9994b173c859f086111fdffa340aaa17f2d9c458dcee16f6d0"
)

func syntheticPin(material string) string {
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])
}

func denyProjection(t *testing.T, body []byte, pins []string) {
	t.Helper()
	if got, err := ProjectAddresses(body, pins); got != nil || err != ErrInvalid {
		t.Fatal("expected a static error and no partial projection")
	}
}

func TestProjectAddressesExactWireFormat(t *testing.T) {
	const other = ":65535/segment?a=b+c&d=3#Other"
	pins := []string{projectionPin, syntheticPin(projectionPrefix + "_" + other)}
	plain := "~~~???\r\n" + projectionPrefix + "second.example" + other + "\r" +
		"unrelated UTF-8 ✔\n" + projectionPrefix + "localhost:22#ignored\n" +
		projectionPrefix + "edge.example" + projectionSuffix + "\n"
	for len(plain)%3 != 1 {
		plain += "\n"
	}
	want := `{"version":1,"exits":[{"key":"` + pins[0] + `","server":"edge.example"},{"key":"` +
		pins[1] + `","server":"second.example"}]}`
	check := func(body string) {
		t.Helper()
		got, err := ProjectAddresses([]byte(body), pins)
		if err != nil || string(got) != want {
			t.Fatal("failed to project the pinned addresses in policy order")
		}
	}
	check(plain)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		text := enc.EncodeToString([]byte(plain))
		check(text)
		check(text[:19] + "\r\n" + text[19:] + "\n")
	}
	standard := base64.StdEncoding.EncodeToString([]byte(plain))
	denyProjection(t, []byte(strings.Replace(standard, "+", "-", 1)), pins)
	denyProjection(t, []byte(standard[:12]+" "+standard[12:]), pins)
	denyProjection(t, []byte(standard+"="), pins)
	// With one byte in the final group the lower four bits must be zero.
	dirty := []byte(standard)
	dirty[len(dirty)-3]++
	denyProjection(t, dirty, pins)
	denyProjection(t, bytes.TrimRight(dirty, "="), pins)
	invalidText := append([]byte(plain), 0xff)
	denyProjection(t, invalidText, pins)
	denyProjection(t, []byte(base64.StdEncoding.EncodeToString(invalidText)), pins)
}

func TestProjectAddressesOnlyServerMayChange(t *testing.T) {
	const link = projectionPrefix + "first.example" + projectionSuffix
	changed := projectionPrefix + "other.example" + projectionSuffix
	pins := []string{projectionPin}
	if got, err := ProjectAddresses([]byte(changed), pins); err != nil || string(got) !=
		`{"version":1,"exits":[{"key":"`+projectionPin+`","server":"other.example"}]}` {
		t.Fatal("a permitted address change lost its pin")
	}
	for _, body := range []string{
		"", link + "\n" + link, link + "\r\n" + changed, link + "\n" + projectionPrefix + "localhost" + projectionSuffix,
		" " + link, link + " ", strings.Replace(link, "%2F", "%2f", 1), strings.Replace(link, "%2F", "/", 1),
		strings.Replace(link, "443", "1443", 1), strings.Replace(link, "89ab", "89AB", 1),
		strings.Replace(link, "security=tls&path=%2Fa", "path=%2Fa&security=tls", 1),
		strings.Replace(link, "%20", "+", 1), strings.TrimSuffix(link, "#Lab%20X"),
	} {
		denyProjection(t, []byte(body), pins)
	}
	for _, bad := range [][]string{
		nil, {""}, {projectionPin, projectionPin}, {strings.ToUpper(projectionPin)},
		{projectionPin[:63]}, {projectionPin + "0"}, {strings.Repeat("x", 64)},
		{projectionPin, strings.Repeat("0", 64)},
	} {
		denyProjection(t, []byte(link), bad)
	}
}

func TestProjectAddressesStrictEnvelope(t *testing.T) {
	for _, suffix := range []string{":0?x", ":01?x", ":65536?x", ":999999?x", ":1", ":1?", ":1x", ":1/тест", ":1/a b", ":1#x\t"} {
		pin := syntheticPin(projectionPrefix + "_" + suffix)
		denyProjection(t, []byte(projectionPrefix+"edge.example"+suffix), []string{pin})
	}
	for _, prefix := range []string{"VLESS://" + syntheticID() + "@", "vless://user@", strings.Replace(projectionPrefix, "89ab", "89az", 1)} {
		pin := syntheticPin(prefix + "_" + projectionSuffix)
		denyProjection(t, []byte(prefix+"edge.example"+projectionSuffix), []string{pin})
	}
}

func TestProjectAddressesPublicHosts(t *testing.T) {
	label := strings.Repeat("a", 63)
	longest := label + "." + label + "." + label + "." + strings.Repeat("z", 61)
	pins := []string{projectionPin}
	for _, host := range []string{"a.example", "1.x-y.example", "edge-1.example", longest, netip.AddrFrom4([4]byte{1, 1, 1, 1}).String()} {
		if _, err := ProjectAddresses([]byte(projectionPrefix+host+projectionSuffix), pins); err != nil {
			t.Fatal("valid synthetic public address rejected")
		}
	}
	denied := []string{
		"", "localhost", "a", "edge.EXAMPLE", "edge.example.", "edge..example", ".example", "a-.example", "-a.example",
		"edge.example.a", "edge.123", "edge.x2", "edge_1.example", "edge%2eexample", "хост.example", longest + "z", label + "a.example",
		"[::1]", "1.1.1.256", "001.1.1.1", "127.1", "2130706433", "0x7f.0.0.1", "127.0.0.0x1",
		"example.com", "a.example.net", "deep.a.example.org",
	}
	for _, suffix := range []string{"localhost", "local", "internal", "lan", "home", "corp", "private", "localdomain", "arpa", "onion", "test", "invalid", "alt"} {
		denied = append(denied, "edge."+suffix)
	}
	for _, ip := range [][4]byte{
		{0, 0, 0, 1}, {10, 0, 0, 1}, {100, 64, 0, 1}, {100, 127, 255, 254}, {127, 0, 0, 1},
		{169, 254, 0, 1}, {172, 16, 0, 1}, {192, 0, 0, 1}, {192, 0, 2, 1}, {192, 88, 99, 1}, {192, 168, 0, 1},
		{198, 18, 0, 1}, {198, 19, 255, 254}, {198, 51, 100, 1}, {203, 0, 113, 1}, {224, 0, 0, 1}, {240, 0, 0, 1}, {255, 255, 255, 255},
	} {
		denied = append(denied, netip.AddrFrom4(ip).String())
	}
	for i, host := range denied {
		if got, err := ProjectAddresses([]byte(projectionPrefix+host+projectionSuffix), pins); err != ErrInvalid || got != nil {
			t.Fatalf("unsafe host case %d was accepted", i)
		}
	}
}

func TestProjectAddressesBounds(t *testing.T) {
	var body strings.Builder
	var pins []string
	for i := 0; i < 65; i++ {
		suffix := ":1#" + strconv.Itoa(i)
		pins = append(pins, syntheticPin(projectionPrefix+"_"+suffix))
		body.WriteString(projectionPrefix + "edge.example" + suffix + "\n")
	}
	if _, err := ProjectAddresses([]byte(body.String()), pins[:64]); err != nil {
		t.Fatal("64 selected exits among unrelated rows should fit")
	}
	denyProjection(t, []byte(body.String()), pins)
	large := bytes.Repeat([]byte{'x'}, (8<<20)+1)
	copy(large, projectionPrefix+"edge.example"+projectionSuffix+"\n")
	if _, err := ProjectAddresses(large[:len(large)-1], []string{projectionPin}); err != nil {
		t.Fatal("body at the byte limit was rejected")
	}
	denyProjection(t, large, []string{projectionPin})
}
