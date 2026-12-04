package source

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractZIP(t *testing.T) {
	t.Parallel()
	var content bytes.Buffer
	writer := zip.NewWriter(&content)
	file, _ := writer.Create("service/requirements.txt")
	_, _ = file.Write([]byte("django==4.2.7\n"))
	_ = writer.Close()
	path := writeArchive(t, "source.zip", content.Bytes())
	destination := filepath.Join(t.TempDir(), "out")
	if err := ExtractArchive(context.Background(), path, destination); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(destination, "service", "requirements.txt"))
	if err != nil || string(data) != "django==4.2.7\n" {
		t.Fatalf("unexpected extracted content %q, %v", data, err)
	}
}

func TestArchiveRejectsTraversal(t *testing.T) {
	t.Parallel()
	for _, entryName := range []string{"../outside.txt", "..\\outside.txt", "/absolute.txt"} {
		t.Run(entryName, func(t *testing.T) {
			var content bytes.Buffer
			writer := zip.NewWriter(&content)
			file, _ := writer.Create(entryName)
			_, _ = file.Write([]byte("malicious"))
			_ = writer.Close()
			path := writeArchive(t, "traversal.zip", content.Bytes())
			if err := ExtractArchive(context.Background(), path, filepath.Join(t.TempDir(), "out")); err == nil {
				t.Fatalf("expected %q to be rejected", entryName)
			}
		})
	}
}

func TestArchiveRejectsOversizedEntry(t *testing.T) {
	t.Parallel()
	// Exercise the actual post-decompression boundary without creating a 100 MB test asset.
	err := writeExtracted(context.Background(), zeroReader{}, filepath.Join(t.TempDir(), "bomb.bin"), &extractBudget{})
	if err == nil || !strings.Contains(err.Error(), "100 MB") {
		t.Fatalf("expected decompressed size limit error, got %v", err)
	}
}

type zeroReader struct{}

func (zeroReader) Read(buffer []byte) (int, error) {
	for i := range buffer {
		buffer[i] = 0
	}
	return len(buffer), nil
}

func TestExtractBudgetLimits(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		budget extractBudget
	}{{name: "file count", budget: extractBudget{files: MaxExtractedFiles}}, {name: "total bytes", budget: extractBudget{bytes: MaxTotalSize - 2}}} {
		t.Run(tt.name, func(t *testing.T) {
			err := writeExtracted(context.Background(), strings.NewReader("more than two bytes"), filepath.Join(t.TempDir(), "file.txt"), &tt.budget)
			if err == nil {
				t.Fatal("expected budget limit to be enforced")
			}
		})
	}
}

func TestTarGzIgnoresSymlinks(t *testing.T) {
	t.Parallel()
	var content bytes.Buffer
	compressed := gzip.NewWriter(&content)
	writer := tar.NewWriter(compressed)
	_ = writer.WriteHeader(&tar.Header{Name: "escape", Typeflag: tar.TypeSymlink, Linkname: "../../outside", Mode: 0o777})
	_ = writer.WriteHeader(&tar.Header{Name: "go.mod", Typeflag: tar.TypeReg, Size: 11, Mode: 0o644})
	_, _ = writer.Write([]byte("module demo"))
	_ = writer.Close()
	_ = compressed.Close()
	path := writeArchive(t, "source.tar.gz", content.Bytes())
	destination := filepath.Join(t.TempDir(), "out")
	if err := ExtractArchive(context.Background(), path, destination); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(destination, "escape")); !os.IsNotExist(err) {
		t.Fatal("symbolic link must not be materialized")
	}
}

func TestExtractionHonorsCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ExtractArchive(ctx, "unused.zip", t.TempDir()); err == nil {
		t.Fatal("expected cancellation")
	}
}

func writeArchive(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
