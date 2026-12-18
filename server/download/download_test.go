package download

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testManifest = `{
  "schema_version": 1,
  "updated_at": "2026-12-16T10:00:00Z",
  "channels": {
    "stable": {
      "version": "1.0.5",
      "published_at": "2026-12-16T10:00:00Z",
      "notes": "测试发行说明",
      "minimum_version": "1.0.0",
      "artifacts": [
        {"name":"p2wlan-agent.bin","platform":"linux","arch":"x86_64","kind":"binary","size":2097152,"sha256":"b26af03c7c709a0c2dc0bf12f95ef9a11ba3a6e0172f9a049c95b3950e3c91ee","description":"测试包"}
      ]
    }
  }
}`

func newTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, manifestFileName), []byte(testManifest), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "p2wlan-agent.bin"), []byte("artifact-body"), 0o600); err != nil {
		t.Fatalf("write artifact: %v", err)
	}
	server, err := New(dir, "https://p2wlan.example:8888/")
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	server.logf = func(string, ...any) {}
	return server, dir
}

func newMux(t *testing.T, server *Server) *http.ServeMux {
	t.Helper()
	mux := http.NewServeMux()
	server.RegisterRoutes(mux)
	return mux
}

func TestDownloadPageRendersAdvertisedArtifacts(t *testing.T) {
	server, _ := newTestServer(t)
	recorder := httptest.NewRecorder()
	newMux(t, server).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/download/", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("page status = %d, want %d", recorder.Code, http.StatusOK)
	}
	if got := recorder.Header().Get("Cache-Control"); got != pageCacheControl {
		t.Fatalf("page cache control = %q, want %q", got, pageCacheControl)
	}
	body := recorder.Body.String()
	for _, want := range []string{
		"1.0.5",
		"测试发行说明",
		"p2wlan-agent.bin",
		"2.00 MB",
		"b26af03c7c709a0c…",
		"https://p2wlan.example:8888/download/files/p2wlan-agent.bin",
		"2026-12-16T10:00:00Z",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("page body is missing %q", want)
		}
	}
}

func TestDownloadPageShowsPerArtifactVersionAndCreationTime(t *testing.T) {
	server, dir := newTestServer(t)
	manifest := `{
  "schema_version": 1,
  "updated_at": "2026-12-18T04:10:00Z",
  "channels": {
    "stable": {
      "version": "1.0.5",
      "published_at": "2026-12-17T15:28:56Z",
      "notes": "修复版",
      "artifacts": [
        {"name":"p2wlan-agent.bin","platform":"android","arch":"arm64-v8a","kind":"apk","size":1048576,"sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","description":"修复包","version":"1.0.6 build 182b6f07","built_at":"2026-12-18T03:58:00Z"}
      ]
    }
  }
}`
	if err := os.WriteFile(filepath.Join(dir, manifestFileName), []byte(manifest), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	recorder := httptest.NewRecorder()
	newMux(t, server).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/download/", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("page status = %d, want %d", recorder.Code, http.StatusOK)
	}
	body := recorder.Body.String()
	for _, want := range []string{
		"1.0.6 build 182b6f07", // per-artifact version overrides the channel version
		"2026-12-18 11:58",     // built_at rendered in the display zone
		`data-label="版本"`,
		`data-label="创建时间"`,
		"@media (max-width: 760px)",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("page body is missing %q", want)
		}
	}
}

func TestDownloadPageFallsBackToChannelVersionAndEmptyBuildTime(t *testing.T) {
	server, _ := newTestServer(t)
	recorder := httptest.NewRecorder()
	newMux(t, server).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/download/", nil))
	body := recorder.Body.String()
	if !strings.Contains(body, "1.0.5") {
		t.Fatal("expected the channel version to stand in for a missing artifact version")
	}
	if !strings.Contains(body, "—") {
		t.Fatal("expected a placeholder for a missing creation time")
	}
}

func TestDownloadPageServesPathOutsideFilesPrefix(t *testing.T) {
	server, _ := newTestServer(t)
	recorder := httptest.NewRecorder()
	newMux(t, server).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/download/anything", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}
	if !strings.Contains(recorder.Body.String(), "P2WLAN 下载") {
		t.Fatal("expected the rendered download page")
	}
}

func TestDownloadFileServesAdvertisedArtifact(t *testing.T) {
	server, _ := newTestServer(t)
	recorder := httptest.NewRecorder()
	newMux(t, server).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/download/files/p2wlan-agent.bin", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}
	if body := recorder.Body.String(); body != "artifact-body" {
		t.Fatalf("body = %q, want %q", body, "artifact-body")
	}
	headers := recorder.Header()
	if got := headers.Get("Content-Disposition"); got != `attachment; filename="p2wlan-agent.bin"` {
		t.Fatalf("content disposition = %q", got)
	}
	if got := headers.Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("content type = %q", got)
	}
	if got := headers.Get("Cache-Control"); got != fileCacheControl {
		t.Fatalf("cache control = %q", got)
	}
	if got := headers.Get("X-Checksum-Sha256"); got != "b26af03c7c709a0c2dc0bf12f95ef9a11ba3a6e0172f9a049c95b3950e3c91ee" {
		t.Fatalf("checksum header = %q", got)
	}
}

func TestDownloadFileRejectsNamesOutsideTheManifest(t *testing.T) {
	server, dir := newTestServer(t)
	if err := os.WriteFile(filepath.Join(dir, "unlisted.bin"), []byte("secret"), 0o600); err != nil {
		t.Fatalf("write unlisted file: %v", err)
	}
	cases := []string{
		"/download/files/unlisted.bin",
		"/download/files/manifest.json",
		"/download/files/..%2fmanifest.json",
		"/download/files/missing.bin",
	}
	mux := newMux(t, server)
	for _, target := range cases {
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, want %d", target, recorder.Code, http.StatusNotFound)
		}
	}
}

func TestDownloadPageFailsClosedWithoutManifest(t *testing.T) {
	server, dir := newTestServer(t)
	if err := os.Remove(filepath.Join(dir, manifestFileName)); err != nil {
		t.Fatalf("remove manifest: %v", err)
	}
	recorder := httptest.NewRecorder()
	newMux(t, server).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/download/", nil))
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusInternalServerError)
	}
}

func TestNewRejectsEmptyDirectory(t *testing.T) {
	if _, err := New("  ", "https://example"); err == nil {
		t.Fatal("expected an error for an empty download directory")
	}
}
