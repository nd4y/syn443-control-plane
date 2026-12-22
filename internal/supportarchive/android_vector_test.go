package supportarchive

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// Android regenerates these bytes with RemoteSupportArchive.create. Use the
// same public fixture here, without re-serializing either JSON document.
func TestAndroidRemoteSupportArchiveMatchesPortableVector(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/v1/support-archive-android-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		SchemaVersion  int    `json:"schemaVersion"`
		Purpose        string `json:"purpose"`
		Health         string `json:"healthUtf8"`
		ArchiveBytes   int    `json:"archiveBytes"`
		ManifestBytes  int    `json:"manifestBytes"`
		ZIPSHA256      string `json:"zipSha256"`
		ManifestSHA256 string `json:"manifestSha256"`
		ArchiveBase64  string `json:"archiveBase64"`
	}
	if json.Unmarshal(raw, &v) != nil || v.SchemaVersion != 1 || v.Purpose != "synthetic-android-remote-projection" ||
		v.Health != `{"phase":"Off","reason":"user_stop","schemaVersion":1}` {
		t.Fatal("invalid synthetic Android projection vector")
	}
	archive, err := base64.StdEncoding.Strict().DecodeString(v.ArchiveBase64)
	if err != nil || len(archive) != v.ArchiveBytes || len(archive) < 22 || len(archive) > MaxArchiveBytes ||
		hash(archive) != v.ZIPSHA256 {
		t.Fatal("Android archive length or digest mismatch")
	}
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil || len(reader.File) != 2 || reader.File[0].Name != "health.json" || reader.File[1].Name != manifestName {
		t.Fatal("unexpected Android archive members")
	}
	dir, count, err := directory(archive)
	if err != nil || count != 2 {
		t.Fatal("invalid Android archive directory")
	}
	health, next, err := storedBody(archive, 0, dir, maxComponentBytes, reader.File[0])
	if err != nil || string(health) != v.Health {
		t.Fatal("Android health projection differs from approved source")
	}
	manifest, end, err := storedBody(archive, next, dir, MaxManifestBytes, reader.File[1])
	if err != nil || end != dir || len(manifest) != v.ManifestBytes || hash(manifest) != v.ManifestSHA256 {
		t.Fatal("Android manifest length or digest mismatch")
	}
	frame, err := VerifyRemoteFrame(archive, v.ZIPSHA256, manifest)
	if err != nil || frame != (Frame{Bytes: len(archive), PresentComponents: 1, Complete: false}) {
		t.Fatal("Android remote projection rejected or misclassified")
	}
	// The preview must be byte-identical even when the JSON content is unchanged.
	if _, err := VerifyRemoteFrame(archive, v.ZIPSHA256, append([]byte{' '}, manifest...)); err == nil {
		t.Fatal("changed Android manifest preview accepted")
	}
}
