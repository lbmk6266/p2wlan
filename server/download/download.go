// Package download serves the public client download page and the release
// artifacts it advertises.
//
// The page is rendered from the manifest the release pipeline publishes next to
// the artifacts. Keeping the manifest as the single source of truth means the
// page, the advertised SHA-256 values and the served files can never disagree:
// a file is only downloadable when the manifest lists it.
package download

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	manifestFileName = "manifest.json"
	// maxManifestBytes bounds how much of the manifest is read so a damaged or
	// hostile file cannot exhaust memory on the control plane.
	maxManifestBytes = 1 << 20
	// pageCacheControl keeps the rendered page out of caches: it is derived
	// from a file operators replace in place.
	pageCacheControl = "no-store"
	// fileCacheControl keeps artifact downloads cheap while still picking up
	// re-published artifacts within five minutes.
	fileCacheControl = "public, max-age=300"
	shortHashLength  = 16
)

// Manifest mirrors the release manifest written by the packaging pipeline.
type Manifest struct {
	SchemaVersion int                `json:"schema_version"`
	UpdatedAt     string             `json:"updated_at"`
	Channels      map[string]Channel `json:"channels"`
}

// Channel is one release channel (for example "stable").
type Channel struct {
	Version        string     `json:"version"`
	PublishedAt    string     `json:"published_at"`
	Notes          string     `json:"notes"`
	MinimumVersion string     `json:"minimum_version"`
	Artifacts      []Artifact `json:"artifacts"`
}

// Artifact is one downloadable file advertised by a channel.
type Artifact struct {
	Name        string `json:"name"`
	Platform    string `json:"platform"`
	Arch        string `json:"arch"`
	Kind        string `json:"kind"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
	Description string `json:"description"`
	// Version is the client build the artifact carries. It may legitimately
	// differ from the channel version (for example a fix build published next
	// to a release), so the page shows it per artifact and only falls back to
	// the channel version when the manifest omits it.
	Version string `json:"version"`
	// BuiltAt is the RFC3339 timestamp of the build that produced the
	// artifact. It is separate from the channel's published_at: a re-published
	// older build keeps its own creation time.
	BuiltAt string `json:"built_at"`
}

// Server serves the download page and its artifacts from one directory.
type Server struct {
	dir     string
	baseURL string
	logf    func(string, ...any)
}

type artifactView struct {
	Description string
	Name        string
	Platform    string
	Arch        string
	Kind        string
	SizeLabel   string
	ShortSHA256 string
	Version     string
	BuiltAt     string
	URL         string
}

type channelView struct {
	Name        string
	Version     string
	PublishedAt string
	Notes       string
	Artifacts   []artifactView
}

type pageView struct {
	UpdatedAt string
	Channels  []channelView
}

// New prepares a download page backed by dir. baseURL is the externally
// visible server root used to build absolute artifact links; an empty baseURL
// yields root-relative links.
func New(dir, baseURL string) (*Server, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, errors.New("download directory must not be empty")
	}
	absolute, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("resolve download directory: %w", err)
	}
	return &Server{
		dir:     absolute,
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		logf:    log.Printf,
	}, nil
}

// RegisterRoutes wires the page and the artifact routes onto mux.
func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /download", s.servePage)
	mux.HandleFunc("GET /download/", s.servePage)
	mux.HandleFunc("GET /download/files/{name}", s.serveFile)
}

// Dir reports the directory the page serves artifacts from.
func (s *Server) Dir() string { return s.dir }

func (s *Server) servePage(w http.ResponseWriter, r *http.Request) {
	manifest, err := s.loadManifest()
	if err != nil {
		s.logf("Download page manifest unavailable: %v", err)
		http.Error(w, "download manifest unavailable", http.StatusInternalServerError)
		return
	}
	view := s.buildView(manifest)
	rendered, err := renderPage(view)
	if err != nil {
		s.logf("Download page rendering failed: %v", err)
		http.Error(w, "download page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", pageCacheControl)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(rendered); err != nil {
		s.logf("Download page write failed: %v", err)
	}
}

func (s *Server) serveFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	manifest, err := s.loadManifest()
	if err != nil {
		s.logf("Download artifact lookup failed: %v", err)
		http.NotFound(w, r)
		return
	}
	artifact, ok := findArtifact(manifest, name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	localPath, err := s.artifactPath(artifact.Name)
	if err != nil {
		s.logf("Download artifact rejected: %v", err)
		http.NotFound(w, r)
		return
	}
	handle, err := os.Open(localPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.logf("Download artifact open failed: %v", err)
		}
		http.NotFound(w, r)
		return
	}
	defer handle.Close()
	info, err := handle.Stat()
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", fileCacheControl)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", artifact.Name))
	if artifact.SHA256 != "" {
		w.Header().Set("X-Checksum-Sha256", artifact.SHA256)
	}
	http.ServeContent(w, r, artifact.Name, info.ModTime(), handle)
}

// artifactPath resolves name inside the download directory and refuses
// anything that could escape it.
func (s *Server) artifactPath(name string) (string, error) {
	if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("artifact name %q is not a bare file name", name)
	}
	if name == "." || name == ".." || strings.EqualFold(name, manifestFileName) {
		return "", fmt.Errorf("artifact name %q is reserved", name)
	}
	resolved := filepath.Join(s.dir, name)
	if !strings.HasPrefix(resolved, s.dir+string(os.PathSeparator)) {
		return "", fmt.Errorf("artifact %q escapes the download directory", name)
	}
	return resolved, nil
}

func (s *Server) loadManifest() (*Manifest, error) {
	handle, err := os.Open(filepath.Join(s.dir, manifestFileName))
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	decoder := json.NewDecoder(&boundedReader{reader: handle, remaining: maxManifestBytes})
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		return nil, err
	}
	return &manifest, nil
}

// boundedReader fails once more than remaining bytes have been consumed.
type boundedReader struct {
	reader    io.Reader
	remaining int
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, errors.New("manifest exceeds the size limit")
	}
	if len(p) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.reader.Read(p)
	b.remaining -= n
	return n, err
}

func findArtifact(manifest *Manifest, name string) (Artifact, bool) {
	for _, channel := range manifest.Channels {
		for _, artifact := range channel.Artifacts {
			if artifact.Name == name {
				return artifact, true
			}
		}
	}
	return Artifact{}, false
}

func (s *Server) buildView(manifest *Manifest) pageView {
	view := pageView{UpdatedAt: manifest.UpdatedAt}
	for name, channel := range manifest.Channels {
		entry := channelView{
			Name:        name,
			Version:     channel.Version,
			PublishedAt: channel.PublishedAt,
			Notes:       channel.Notes,
		}
		for _, artifact := range channel.Artifacts {
			version := strings.TrimSpace(artifact.Version)
			if version == "" {
				version = channel.Version
			}
			entry.Artifacts = append(entry.Artifacts, artifactView{
				Description: artifact.Description,
				Name:        artifact.Name,
				Platform:    artifact.Platform,
				Arch:        artifact.Arch,
				Kind:        artifact.Kind,
				SizeLabel:   formatSize(artifact.Size),
				ShortSHA256: shortHash(artifact.SHA256),
				Version:     version,
				BuiltAt:     formatBuiltAt(artifact.BuiltAt),
				URL:         s.artifactURL(artifact.Name),
			})
		}
		view.Channels = append(view.Channels, entry)
	}
	sort.Slice(view.Channels, func(i, j int) bool {
		return channelLess(view.Channels[i].Name, view.Channels[j].Name)
	})
	return view
}

// channelLess keeps "stable" first and orders the rest alphabetically so the
// page is stable across requests even though the manifest is a map.
func channelLess(left, right string) bool {
	if left == right {
		return false
	}
	const preferred = "stable"
	switch {
	case left == preferred:
		return true
	case right == preferred:
		return false
	default:
		return left < right
	}
}

func (s *Server) artifactURL(name string) string {
	return s.baseURL + "/download/files/" + url.PathEscape(name)
}

func formatSize(size int64) string {
	if size < 0 {
		size = 0
	}
	return fmt.Sprintf("%.2f MB", float64(size)/(1024*1024))
}

// builtAtLayout is the human-readable form of a client creation time.
const builtAtLayout = "2006-01-02 15:04"

// displayZone keeps the page readable for the deployment's audience without
// depending on tzdata being installed in the container image.
var displayZone = time.FixedZone("UTC+8", 8*60*60)

// formatBuiltAt renders a manifest built_at value. Unparseable values are shown
// verbatim instead of being hidden, so a broken manifest stays diagnosable.
func formatBuiltAt(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "—"
	}
	parsed, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return trimmed
	}
	return parsed.In(displayZone).Format(builtAtLayout)
}

func shortHash(hash string) string {
	if len(hash) <= shortHashLength {
		return hash
	}
	return hash[:shortHashLength] + "…"
}

func renderPage(view pageView) ([]byte, error) {
	var builder strings.Builder
	if err := pageTemplate.Execute(&builder, view); err != nil {
		return nil, err
	}
	return []byte(builder.String()), nil
}

var pageTemplate = template.Must(template.New("download").Parse(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>P2WLAN 下载</title>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; font-family: -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif; background: #0f172a; color: #e2e8f0; }
  .wrap { max-width: 920px; margin: 0 auto; padding: 40px 20px 64px; }
  h1 { font-size: 28px; margin: 0 0 6px; }
  .sub { color: #94a3b8; margin-bottom: 28px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 22px; margin-bottom: 18px; }
  .badge { display: inline-block; padding: 2px 10px; border-radius: 999px; background: #065f46; color: #a7f3d0; font-size: 12px; }
  table { width: 100%; border-collapse: collapse; margin-top: 14px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid #334155; font-size: 14px; vertical-align: top; }
  th { color: #94a3b8; font-weight: 500; white-space: nowrap; }
  .table-wrap { overflow-x: auto; }
  a.dl { display: inline-block; padding: 7px 14px; border-radius: 8px; background: #0ea5e9; color: #001018; text-decoration: none; font-weight: 600; white-space: nowrap; }
  a.dl:hover { background: #38bdf8; }
  code { font-family: ui-monospace, Consolas, monospace; font-size: 12px; color: #cbd5e1; word-break: break-all; }
  .empty { color: #fca5a5; }
  footer { margin-top: 26px; color: #64748b; font-size: 13px; }
  @media (max-width: 760px) {
    .wrap { padding: 24px 14px 48px; }
    h1 { font-size: 22px; }
    .sub { margin-bottom: 20px; }
    .card { padding: 16px; }
    .table-wrap { overflow-x: visible; }
    thead { display: none; }
    table, tbody, tr, td { display: block; width: auto; }
    tr { border: 1px solid #334155; border-radius: 12px; padding: 6px 12px; margin-top: 12px; }
    td { border-bottom: 1px dashed #334155; padding: 9px 0; display: flex; justify-content: space-between; align-items: baseline; gap: 12px; }
    tr td:last-child { border-bottom: 0; }
    td::before { content: attr(data-label); color: #94a3b8; flex: 0 0 auto; font-size: 13px; }
    td .cell { text-align: right; min-width: 0; overflow-wrap: anywhere; }
    td.dl-cell { padding-top: 10px; }
    td.dl-cell::before { content: none; }
    a.dl { display: block; text-align: center; }
  }
</style>
</head>
<body>
<div class="wrap">
  <h1>P2WLAN 下载</h1>
  <div class="sub">自建控制面 · 所有安装包均提供 SHA-256 校验值</div>
  {{- if .Channels}}
  {{- range .Channels}}
  <div class="card">
    <span class="badge">{{.Name}}</span>
    <strong style="margin-left:8px;font-size:18px">{{.Version}}</strong>
    <span style="color:#94a3b8;margin-left:10px">发布于 {{.PublishedAt}}</span>
    <div style="margin-top:10px;color:#cbd5e1">{{.Notes}}</div>
    <div class="table-wrap">
    <table>
      <thead>
      <tr><th>文件</th><th>版本</th><th>平台</th><th>大小</th><th>创建时间</th><th>SHA-256</th><th></th></tr>
      </thead>
      <tbody>
      {{- range .Artifacts}}
      <tr>
        <td data-label="文件"><div class="cell">{{.Description}}<br><code>{{.Name}}</code></div></td>
        <td data-label="版本"><div class="cell">{{.Version}}</div></td>
        <td data-label="平台"><div class="cell">{{.Platform}}/{{.Arch}}<br>{{.Kind}}</div></td>
        <td data-label="大小"><div class="cell">{{.SizeLabel}}</div></td>
        <td data-label="创建时间"><div class="cell">{{.BuiltAt}}</div></td>
        <td data-label="SHA-256"><div class="cell"><code>{{.ShortSHA256}}</code></div></td>
        <td class="dl-cell"><a class="dl" href="{{.URL}}">下载</a></td>
      </tr>
      {{- end}}
      </tbody>
    </table>
    </div>
  </div>
  {{- end}}
  {{- else}}
  <div class="card"><span class="empty">暂无可下载的发行包</span></div>
  {{- end}}
  <footer>P2WLAN · 生成时间 {{.UpdatedAt}}</footer>
</div>
</body>
</html>
`))
