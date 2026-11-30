// release-sbom inventories the already scanned runtime bytes; it never executes them.
package main

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
)

const mainModule = "github.com/nd4y/syn443-control-plane"
const maxBinary = 64 << 20
const maxJSON = 256 << 10

var binaries = []string{"enrollment-api", "enrollment-worker", "enrollment-admin", "support-chat-web", "resource-inspect", "control-api", "source-worker", "overlay-worker", "telemetry-ingest"}
var sourcePattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var versionPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
var modulePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}/[A-Za-z0-9._~/-]+$`)
var toolchainPattern = regexp.MustCompile(`^go1\.[0-9]+\.[0-9]+$`)

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}
type component struct {
	Type       string     `json:"type"`
	Ref        string     `json:"bom-ref"`
	Name       string     `json:"name"`
	Version    string     `json:"version"`
	Hashes     []hash     `json:"hashes,omitempty"`
	Properties []property `json:"properties"`
}
type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}
type lifecycle struct {
	Phase string `json:"phase"`
}
type metadata struct {
	Lifecycles []lifecycle `json:"lifecycles"`
	Component  component   `json:"component"`
}
type composition struct {
	Aggregate    string   `json:"aggregate"`
	Assemblies   []string `json:"assemblies"`
	Dependencies []string `json:"dependencies"`
}
type bom struct {
	Schema       string        `json:"$schema"`
	Format       string        `json:"bomFormat"`
	SpecVersion  string        `json:"specVersion"`
	Version      int           `json:"version"`
	Metadata     metadata      `json:"metadata"`
	Components   []component   `json:"components"`
	Dependencies []dependency  `json:"dependencies"`
	Compositions []composition `json:"compositions"`
}
type moduleIdentity struct{ Path, Version, Sum string }
type policy struct {
	Toolchain string
	Modules   map[string]moduleIdentity
}

// Input failures deliberately omit paths, settings and rejected values.
func invalid() error                 { return errors.New("invalid or unsupported release SBOM input") }
func digest(data []byte) string      { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func unknownLicense() property       { return property{"syn443:license-status", "unknown"} }
func validVersion(value string) bool { return len(value) <= 128 && versionPattern.MatchString(value) }
func validModule(value string) bool {
	return len(value) <= 256 && modulePattern.MatchString(value) && !strings.Contains(value, "..") && !strings.HasSuffix(value, "/") && !strings.Contains(value, "//")
}
func validSum(value string) bool {
	if !strings.HasPrefix(value, "h1:") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "h1:"))
	return err == nil && len(raw) == 32 && "h1:"+base64.StdEncoding.EncodeToString(raw) == value
}
func readRegular(path string, maximum int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > maximum {
		return nil, invalid()
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, invalid()
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, invalid()
	}
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(data)) != before.Size() {
		return nil, invalid()
	}
	return data, nil
}

// Accept this repository's deliberately small module grammar, not arbitrary
// replacement/tool/workspace directives. New syntax requires explicit review.
func parsePolicy(mod, sums []byte) (policy, error) {
	p := policy{Modules: map[string]moduleIdentity{}}
	if len(mod) > 64<<10 || len(sums) > 256<<10 {
		return p, invalid()
	}
	block, mainSeen, goSeen := false, false, false
	for _, line := range strings.Split(string(mod), "\n") {
		line, _, _ = strings.Cut(line, "//")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if block && len(fields) == 1 && fields[0] == ")" {
			block = false
			continue
		}
		if !block {
			if len(fields) != 2 {
				return p, invalid()
			}
			switch fields[0] {
			case "module":
				if mainSeen || fields[1] != mainModule {
					return p, invalid()
				}
				mainSeen = true
			case "go":
				if goSeen || !toolchainPattern.MatchString("go"+fields[1]) {
					return p, invalid()
				}
				goSeen = true
			case "toolchain":
				if p.Toolchain != "" || !toolchainPattern.MatchString(fields[1]) {
					return p, invalid()
				}
				p.Toolchain = fields[1]
			case "require":
				if fields[1] != "(" {
					return p, invalid()
				}
				block = true
			default:
				return p, invalid()
			}
			continue
		}
		if len(fields) != 2 || !validModule(fields[0]) || !validVersion(fields[1]) {
			return p, invalid()
		}
		if _, exists := p.Modules[fields[0]]; exists {
			return p, invalid()
		}
		p.Modules[fields[0]] = moduleIdentity{Path: fields[0], Version: fields[1]}
	}
	if block || !mainSeen || !goSeen || p.Toolchain == "" || len(p.Modules) == 0 || len(p.Modules) > 128 {
		return p, invalid()
	}
	for _, line := range strings.Split(string(sums), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return p, invalid()
		}
		entry, exists := p.Modules[fields[0]]
		if !exists || fields[1] != entry.Version {
			continue
		}
		if entry.Sum != "" || !validSum(fields[2]) {
			return p, invalid()
		}
		entry.Sum = fields[2]
		p.Modules[fields[0]] = entry
	}
	for _, entry := range p.Modules {
		if entry.Sum == "" {
			return p, invalid()
		}
	}
	return p, nil
}

func parseManifest(raw []byte) (map[string]string, error) {
	result := map[string]string{}
	if len(raw) > 4096 || !bytes.HasSuffix(raw, []byte("\n")) {
		return nil, invalid()
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		fields := strings.Split(line, "  ")
		if len(fields) != 2 || len(fields[0]) != 64 {
			return nil, invalid()
		}
		decoded, err := hex.DecodeString(fields[0])
		if err != nil || hex.EncodeToString(decoded) != fields[0] {
			return nil, invalid()
		}
		found := false
		for _, name := range binaries {
			if fields[1] == name {
				found = true
			}
		}
		if !found || result[fields[1]] != "" {
			return nil, invalid()
		}
		result[fields[1]] = fields[0]
	}
	if len(result) != len(binaries) {
		return nil, invalid()
	}
	return result, nil
}

func checkELF(data []byte) error {
	file, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return invalid()
	}
	defer file.Close()
	if file.Class != elf.ELFCLASS64 || file.Data != elf.ELFDATA2LSB || file.Machine != elf.EM_X86_64 || file.Type != elf.ET_EXEC || file.OSABI != elf.ELFOSABI_NONE {
		return invalid()
	}
	for _, program := range file.Progs {
		if program.Type == elf.PT_INTERP || program.Type == elf.PT_DYNAMIC {
			return invalid()
		}
	}
	return nil
}

func inspectInfo(info *debug.BuildInfo, name, source string, p policy) ([]moduleIdentity, error) {
	if info == nil || info.GoVersion != p.Toolchain || info.Path != mainModule+"/cmd/"+name || info.Main.Path != mainModule || info.Main.Sum != "" || info.Main.Replace != nil || (info.Main.Version != "(devel)" && !validVersion(info.Main.Version)) || len(info.Deps) > 128 || len(info.Settings) > 64 {
		return nil, invalid()
	}
	settings := map[string]string{}
	for _, setting := range info.Settings {
		if len(setting.Key) > 64 || len(setting.Value) > 4096 {
			return nil, invalid()
		}
		if _, exists := settings[setting.Key]; exists {
			return nil, invalid()
		}
		settings[setting.Key] = setting.Value
	}
	for key, expected := range map[string]string{"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0", "vcs": "git", "vcs.revision": source, "-trimpath": "true"} {
		if settings[key] != expected {
			return nil, invalid()
		}
	}
	if settings["vcs.modified"] != "true" && settings["vcs.modified"] != "false" {
		return nil, invalid()
	}
	seen := map[string]bool{}
	modules := []moduleIdentity{}
	for _, module := range info.Deps {
		if module == nil || module.Replace != nil || seen[module.Path] {
			return nil, invalid()
		}
		expected, exists := p.Modules[module.Path]
		if !exists || module.Version != expected.Version || module.Sum != expected.Sum {
			return nil, invalid()
		}
		seen[module.Path] = true
		modules = append(modules, expected)
	}
	sort.Slice(modules, func(i, j int) bool { return modules[i].Path < modules[j].Path })
	return modules, nil
}

func makeBOM(directory, source string, p policy) ([]byte, error) {
	if !sourcePattern.MatchString(source) {
		return nil, invalid()
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, invalid()
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != len(binaries)+2 {
		return nil, invalid()
	}
	expected := map[string]bool{"SOURCE.txt": true, "SHA256SUMS": true}
	for _, name := range binaries {
		expected[name] = true
	}
	for _, entry := range entries {
		if !expected[entry.Name()] {
			return nil, invalid()
		}
	}
	sourceBytes, err := readRegular(filepath.Join(directory, "SOURCE.txt"), 41)
	if err != nil || string(sourceBytes) != source+"\n" {
		return nil, invalid()
	}
	manifest, err := readRegular(filepath.Join(directory, "SHA256SUMS"), 4096)
	if err != nil {
		return nil, err
	}
	sums, err := parseManifest(manifest)
	if err != nil {
		return nil, err
	}
	rootRef := "release:" + source
	toolRef := "toolchain:" + p.Toolchain
	root := component{Type: "application", Ref: rootRef, Name: "control-plane-linux-amd64", Version: source, Properties: []property{{"syn443:source-module", mainModule}, {"syn443:release-manifest-sha256", digest(manifest)}, unknownLicense()}}
	result := bom{Schema: "http://cyclonedx.org/schema/bom-1.6.schema.json", Format: "CycloneDX", SpecVersion: "1.6", Version: 1, Metadata: metadata{Lifecycles: []lifecycle{{Phase: "post-build"}}, Component: root}}
	result.Components = []component{{Type: "framework", Ref: toolRef, Name: "Go", Version: p.Toolchain, Properties: []property{unknownLicense()}}}
	rootDeps := dependency{Ref: rootRef, DependsOn: []string{}}
	allRefs := []string{rootRef, toolRef}
	moduleComponents := map[string]moduleIdentity{}
	for _, name := range binaries {
		data, err := readRegular(filepath.Join(directory, name), maxBinary)
		if err != nil || digest(data) != sums[name] || checkELF(data) != nil {
			return nil, invalid()
		}
		// The digest, ELF header and embedded module metadata all describe these
		// exact bytes. There is no second path open or external binary execution.
		info, err := buildinfo.Read(bytes.NewReader(data))
		if err != nil {
			return nil, invalid()
		}
		modules, err := inspectInfo(info, name, source, p)
		if err != nil {
			return nil, err
		}
		ref := "binary:" + name
		result.Components = append(result.Components, component{Type: "application", Ref: ref, Name: name, Version: source, Hashes: []hash{{Alg: "SHA-256", Content: sums[name]}}, Properties: []property{unknownLicense()}})
		deps := dependency{Ref: ref, DependsOn: []string{toolRef}}
		for _, module := range modules {
			moduleComponents[module.Path] = module
			deps.DependsOn = append(deps.DependsOn, "module:"+module.Path+"@"+module.Version)
		}
		result.Dependencies = append(result.Dependencies, deps)
		rootDeps.DependsOn = append(rootDeps.DependsOn, ref)
		allRefs = append(allRefs, ref)
	}
	paths := make([]string, 0, len(moduleComponents))
	for path := range moduleComponents {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		module := moduleComponents[path]
		ref := "module:" + path + "@" + module.Version
		result.Components = append(result.Components, component{Type: "library", Ref: ref, Name: module.Path, Version: module.Version, Properties: []property{{"syn443:go-module-sum", module.Sum}, unknownLicense()}})
		allRefs = append(allRefs, ref)
	}
	result.Dependencies = append([]dependency{rootDeps}, result.Dependencies...)
	// BuildInfo provides a flat linked-module set, not transitive module edges,
	// embedded assets, container layers, or a verified license inventory.
	result.Compositions = []composition{{Aggregate: "incomplete", Assemblies: allRefs, Dependencies: allRefs}}
	raw, err := json.MarshalIndent(result, "", "  ")
	if err != nil || len(raw)+1 > maxJSON {
		return nil, invalid()
	}
	raw = append(raw, '\n')
	if err = validateSBOM(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func separateOutputPath(input, output string) (string, error) {
	inputDir, err := filepath.Abs(input)
	if err != nil {
		return "", invalid()
	}
	inputDir, err = filepath.EvalSymlinks(inputDir)
	if err != nil {
		return "", invalid()
	}
	outputFile, err := filepath.Abs(output)
	if err != nil {
		return "", invalid()
	}
	outputParent, err := filepath.EvalSymlinks(filepath.Dir(outputFile))
	if err != nil {
		return "", invalid()
	}
	outputFile = filepath.Join(outputParent, filepath.Base(outputFile))
	relative, err := filepath.Rel(inputDir, outputFile)
	if err != nil || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))) {
		return "", invalid()
	}
	return outputFile, nil
}

func run(args []string) error {
	if len(args) != 3 {
		return invalid()
	}
	outputFile, err := separateOutputPath(args[0], args[1])
	if err != nil {
		return err
	}
	mod, err := readRegular("go.mod", 64<<10)
	if err != nil {
		return err
	}
	sums, err := readRegular("go.sum", 256<<10)
	if err != nil {
		return err
	}
	p, err := parsePolicy(mod, sums)
	if err != nil {
		return err
	}
	raw, err := makeBOM(args[0], args[2], p)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(outputFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return invalid()
	}
	_, err = out.Write(raw)
	closeErr := out.Close()
	if err != nil || closeErr != nil {
		return invalid()
	}
	return nil
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "release SBOM validation failed")
		os.Exit(1)
	}
	fmt.Println("Release SBOM verified")
}
