package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

const fixtureSource = "0123456789abcdef0123456789abcdef01234567"
const fixtureModule = "github.com/jackc/pgx/v5"
const fixtureVersion = "v5.11.0"
const fixtureSum = "h1:IzBBtyK9AHqf98cctWFifYSci2hgQR/cd56wB4p+ogg="

func fixturePolicy() policy {
	return policy{Toolchain: "go1.27.4", Modules: map[string]moduleIdentity{fixtureModule: {Path: fixtureModule, Version: fixtureVersion, Sum: fixtureSum}}}
}
func fixtureInfo() *debug.BuildInfo {
	return &debug.BuildInfo{GoVersion: "go1.27.4", Path: mainModule + "/cmd/enrollment-api", Main: debug.Module{Path: mainModule, Version: "v0.0.0-20261130204614-0123456789ab+dirty"}, Deps: []*debug.Module{{Path: fixtureModule, Version: fixtureVersion, Sum: fixtureSum}}, Settings: []debug.BuildSetting{
		{Key: "GOOS", Value: "linux"}, {Key: "GOARCH", Value: "amd64"}, {Key: "CGO_ENABLED", Value: "0"},
		{Key: "vcs", Value: "git"}, {Key: "vcs.revision", Value: fixtureSource}, {Key: "vcs.modified", Value: "true"}, {Key: "-trimpath", Value: "true"},
	}}
}

func TestBuildInfoUsesOnlyDeclaredLinkedModulesAndAllowsEvidenceDirtyTree(t *testing.T) {
	p := fixturePolicy()
	p.Modules["golang.org/x/sync"] = moduleIdentity{Path: "golang.org/x/sync", Version: "v0.24.0", Sum: fixtureSum}
	info := fixtureInfo()
	// This unexported setting demonstrates that raw compiler data is not copied.
	info.Settings = append(info.Settings, debug.BuildSetting{Key: "-ldflags", Value: "private-build-value"})
	modules, err := inspectInfo(info, "enrollment-api", fixtureSource, p)
	if err != nil || len(modules) != 1 || modules[0].Path != fixtureModule {
		t.Fatal("linked subset was not preserved")
	}
	info.Main.Version = "(devel)"
	info.Settings[5].Value = "false"
	if _, err := inspectInfo(info, "enrollment-api", fixtureSource, p); err != nil {
		t.Fatal("supported main version rejected")
	}
	info.Deps = nil
	if modules, err := inspectInfo(info, "enrollment-api", fixtureSource, p); err != nil || len(modules) != 0 {
		t.Fatal("stdlib-only executable rejected")
	}
}

func TestBuildInfoRejectsSubstitutionsAndUnsupportedMetadata(t *testing.T) {
	cases := map[string]func(*debug.BuildInfo){
		"toolchain":         func(i *debug.BuildInfo) { i.GoVersion = "go1.27.3" },
		"command":           func(i *debug.BuildInfo) { i.Path = mainModule + "/cmd/enrollment-worker" },
		"main":              func(i *debug.BuildInfo) { i.Main.Path = "example.invalid/private" },
		"main-version":      func(i *debug.BuildInfo) { i.Main.Version = "/private/build" },
		"main-sum":          func(i *debug.BuildInfo) { i.Main.Sum = fixtureSum },
		"main-replacement":  func(i *debug.BuildInfo) { i.Main.Replace = &debug.Module{Path: "../private"} },
		"local-replacement": func(i *debug.BuildInfo) { i.Deps[0].Replace = &debug.Module{Path: "../private"} },
		"versioned-replacement": func(i *debug.BuildInfo) {
			i.Deps[0].Replace = &debug.Module{Path: fixtureModule, Version: fixtureVersion, Sum: fixtureSum}
		},
		"unknown-dependency":   func(i *debug.BuildInfo) { i.Deps[0].Path = "example.invalid/private" },
		"dependency-version":   func(i *debug.BuildInfo) { i.Deps[0].Version = "v5.10.0" },
		"dependency-sum":       func(i *debug.BuildInfo) { i.Deps[0].Sum = "" },
		"duplicate-dependency": func(i *debug.BuildInfo) { i.Deps = append(i.Deps, i.Deps[0]) },
		"nil-dependency":       func(i *debug.BuildInfo) { i.Deps = append(i.Deps, nil) },
		"source":               func(i *debug.BuildInfo) { i.Settings[4].Value = strings.Repeat("a", 40) },
		"goos":                 func(i *debug.BuildInfo) { i.Settings[0].Value = "windows" },
		"arch":                 func(i *debug.BuildInfo) { i.Settings[1].Value = "arm64" },
		"cgo":                  func(i *debug.BuildInfo) { i.Settings[2].Value = "1" },
		"dirty-form":           func(i *debug.BuildInfo) { i.Settings[5].Value = "maybe" },
		"trimpath":             func(i *debug.BuildInfo) { i.Settings[6].Value = "false" },
		"missing-setting":      func(i *debug.BuildInfo) { i.Settings = i.Settings[:5] },
		"duplicate-setting":    func(i *debug.BuildInfo) { i.Settings = append(i.Settings, i.Settings[0]) },
		"oversized-setting": func(i *debug.BuildInfo) {
			i.Settings = append(i.Settings, debug.BuildSetting{Key: "unused", Value: strings.Repeat("x", 4097)})
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			info := fixtureInfo()
			mutate(info)
			_, err := inspectInfo(info, "enrollment-api", fixtureSource, fixturePolicy())
			if err == nil || err.Error() != invalid().Error() {
				t.Fatal("unsupported build info was accepted or leaked")
			}
		})
	}
}

func TestPolicyUsesGoModTuplesNotEveryGoSumEntry(t *testing.T) {
	mod := []byte("module " + mainModule + "\ngo 1.27.0\ntoolchain go1.27.4\nrequire (\n" + fixtureModule + " " + fixtureVersion + " // indirect\n)\n")
	sums := []byte(fixtureModule + " " + fixtureVersion + " " + fixtureSum + "\nexample.invalid/unused v1.0.0 " + fixtureSum + "\n")
	p, err := parsePolicy(mod, sums)
	if err != nil || len(p.Modules) != 1 || p.Modules[fixtureModule].Sum != fixtureSum {
		t.Fatal("declared module policy")
	}
	for name, change := range map[string]func() ([]byte, []byte){
		"replacement": func() ([]byte, []byte) { return append(bytes.Clone(mod), []byte("replace x => ../private\n")...), sums },
		"missing-sum": func() ([]byte, []byte) { return mod, nil },
		"go-mod-only-sum": func() ([]byte, []byte) {
			return mod, bytes.ReplaceAll(sums, []byte(fixtureVersion+" "), []byte(fixtureVersion+"/go.mod "))
		},
		"duplicate-sum": func() ([]byte, []byte) { return mod, append(bytes.Clone(sums), sums...) },
		"invalid-h1":    func() ([]byte, []byte) { return mod, bytes.ReplaceAll(sums, []byte(fixtureSum), []byte("h1:AA==")) },
		"duplicate-module": func() ([]byte, []byte) {
			return bytes.ReplaceAll(mod, []byte(")\n"), []byte(fixtureModule+" "+fixtureVersion+"\n)\n")), sums
		},
		"missing-toolchain": func() ([]byte, []byte) { return bytes.ReplaceAll(mod, []byte("toolchain go1.27.4\n"), nil), sums },
		"oversized":         func() ([]byte, []byte) { return bytes.Repeat([]byte(" "), 64<<10+1), sums },
	} {
		t.Run(name, func(t *testing.T) {
			m, s := change()
			if _, err := parsePolicy(m, s); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
	// The real source whitelist must stay parseable as the dependency lock evolves.
	realMod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	realSums, err := os.ReadFile("../../go.sum")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsePolicy(realMod, realSums); err != nil {
		t.Fatal("current source module grammar unsupported")
	}
}

func fixtureManifest() []byte {
	var output strings.Builder
	for _, name := range binaries {
		output.WriteString(digest([]byte(name)) + "  " + name + "\n")
	}
	return []byte(output.String())
}
func TestCanonicalNineBinaryManifest(t *testing.T) {
	raw := fixtureManifest()
	if got, err := parseManifest(raw); err != nil || len(got) != 9 {
		t.Fatal("canonical manifest")
	}
	for name, bad := range map[string][]byte{
		"missing":         bytes.SplitN(raw, []byte("\n"), 2)[1],
		"duplicate":       append(bytes.Clone(raw), bytes.Split(raw, []byte("\n"))[0]...),
		"crlf":            bytes.ReplaceAll(raw, []byte("\n"), []byte("\r\n")),
		"uppercase":       []byte(strings.ToUpper(string(raw))),
		"extra":           append(bytes.Clone(raw), []byte(strings.Repeat("0", 64)+"  extra\n")...),
		"traversal":       bytes.ReplaceAll(raw, []byte("  enrollment-api\n"), []byte("  ../enrollment-api\n")),
		"missing-newline": raw[:len(raw)-1],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseManifest(bad); err == nil {
				t.Fatal("invalid manifest")
			}
		})
	}
}

func fixtureELF() []byte {
	raw := make([]byte, 64)
	copy(raw, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(raw[16:], 2)
	binary.LittleEndian.PutUint16(raw[18:], 62)
	binary.LittleEndian.PutUint32(raw[20:], 1)
	binary.LittleEndian.PutUint16(raw[52:], 64)
	return raw
}
func TestExecutableFormatMustBeStaticLinuxAMD64(t *testing.T) {
	if err := checkELF(fixtureELF()); err != nil {
		t.Fatal("valid minimal ELF header")
	}
	for name, offset := range map[string]int{"class": 4, "endianness": 5, "abi": 7, "machine": 18, "type": 16} {
		t.Run(name, func(t *testing.T) {
			raw := fixtureELF()
			raw[offset] = 255
			if checkELF(raw) == nil {
				t.Fatal("unsupported executable")
			}
		})
	}
	if checkELF([]byte("MZ-not-ELF")) == nil {
		t.Fatal("non-ELF accepted")
	}
	raw := fixtureELF()
	raw = append(raw, make([]byte, 56)...)
	binary.LittleEndian.PutUint64(raw[32:], 64)
	binary.LittleEndian.PutUint16(raw[54:], 56)
	binary.LittleEndian.PutUint16(raw[56:], 1)
	for _, kind := range []uint32{2, 3} {
		binary.LittleEndian.PutUint32(raw[64:], kind)
		if checkELF(raw) == nil {
			t.Fatal("dynamic program header")
		}
	}
	// A parseable ELF alone is never accepted as evidence of a Go build.
	if _, err := buildinfo.Read(bytes.NewReader(fixtureELF())); err == nil {
		t.Fatal("missing Go build info")
	}
}

func TestReleaseInputsRejectRedirectionMutationAndExtraFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range binaries {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "SOURCE.txt"), []byte(fixtureSource+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), fixtureManifest(), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := makeBOM(dir, fixtureSource, fixturePolicy()); err == nil {
		t.Fatal("non-Go binary accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "unexpected"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := makeBOM(dir, fixtureSource, fixturePolicy()); err == nil {
		t.Fatal("extra file accepted")
	}
	if _, err := readRegular(filepath.Join(dir, "enrollment-api"), 1); err == nil {
		t.Fatal("size limit")
	}
	link := filepath.Join(t.TempDir(), "redirected")
	if err := os.Symlink(filepath.Join(dir, "enrollment-api"), link); err != nil {
		t.Skip("platform does not permit symlinks")
	}
	if _, err := readRegular(link, maxBinary); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestOutputTypesDoNotCopyBuildSettingsOrLicenseGuesses(t *testing.T) {
	value := component{Type: "library", Ref: "module:" + fixtureModule + "@" + fixtureVersion, Name: fixtureModule, Version: fixtureVersion, Properties: []property{{"syn443:go-module-sum", fixtureSum}, unknownLicense()}}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"licenses", "hashes", "Settings", "Dir", "private-build-value"} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatal("unconfirmed metadata emitted")
		}
	}
	if !bytes.Contains(raw, []byte(`"value":"unknown"`)) {
		t.Fatal("license status omitted")
	}
}

func TestOutputCannotAlterTheRuntimePackage(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "bom.cdx.json")
	if path, err := separateOutputPath(dir, outside); err != nil || filepath.Base(path) != "bom.cdx.json" {
		t.Fatal("separate output rejected")
	}
	if _, err := separateOutputPath(dir, filepath.Join(dir, "bom.cdx.json")); err == nil {
		t.Fatal("output inside runtime package accepted")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("runtime package changed")
	}
	alias := filepath.Join(t.TempDir(), "runtime-alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Skip("platform does not permit symlinks")
	}
	if _, err := separateOutputPath(dir, filepath.Join(alias, "bom.cdx.json")); err == nil {
		t.Fatal("symlink alias output inside runtime package accepted")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("runtime package changed through alias")
	}
}
