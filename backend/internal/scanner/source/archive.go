package source

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	MaxFileSize       int64 = 100 << 20
	MaxTotalSize      int64 = 1 << 30
	MaxExtractedFiles       = 50000
)

type extractBudget struct {
	files int
	bytes int64
}

func ExtractArchive(ctx context.Context, archivePath, destination string) error {
	if err := os.MkdirAll(destination, 0o750); err != nil {
		return err
	}
	switch {
	case strings.HasSuffix(strings.ToLower(archivePath), ".zip"):
		return extractZIP(ctx, archivePath, destination)
	case strings.HasSuffix(strings.ToLower(archivePath), ".tar.gz"), strings.HasSuffix(strings.ToLower(archivePath), ".tgz"):
		return extractTarGz(ctx, archivePath, destination)
	case strings.HasSuffix(strings.ToLower(archivePath), ".jar"), strings.HasSuffix(strings.ToLower(archivePath), ".war"), strings.HasSuffix(strings.ToLower(archivePath), ".ear"):
		return copyJavaArchive(ctx, archivePath, destination)
	default:
		return errors.New("unsupported archive type; use .zip, .tar.gz, .tgz, .jar, .war or .ear")
	}
}

func copyJavaArchive(ctx context.Context, archivePath, destination string) error {
	input, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	if info.Size() > MaxFileSize {
		return errors.New("Java archive exceeds 100 MB")
	}
	target := filepath.Join(destination, filepath.Base(archivePath))
	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	written, copyErr := copyWithContext(ctx, output, io.LimitReader(input, MaxFileSize+1))
	closeErr := output.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written > MaxFileSize {
		return errors.New("Java archive exceeds 100 MB")
	}
	return nil
}

func extractZIP(ctx context.Context, archivePath, destination string) error {
	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip archive: %w", err)
	}
	defer reader.Close()
	budget := &extractBudget{}
	for _, entry := range reader.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.Mode()&os.ModeSymlink != 0 || !entry.Mode().IsRegular() && !entry.FileInfo().IsDir() {
			continue
		}
		target, err := secureTarget(destination, entry.Name)
		if err != nil {
			return err
		}
		if entry.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
			continue
		}
		if entry.UncompressedSize64 > uint64(MaxFileSize) {
			return fmt.Errorf("archive entry exceeds 100 MB: %s", entry.Name)
		}
		input, err := entry.Open()
		if err != nil {
			return err
		}
		err = writeExtracted(ctx, input, target, budget)
		closeErr := input.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func extractTarGz(ctx context.Context, archivePath, destination string) error {
	file, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("open gzip archive: %w", err)
	}
	defer compressed.Close()
	reader := tar.NewReader(compressed)
	budget := &extractBudget{}
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read tar archive: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		switch header.Typeflag {
		case tar.TypeDir:
			target, err := secureTarget(destination, header.Name)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if header.Size < 0 || header.Size > MaxFileSize {
				return fmt.Errorf("archive entry exceeds 100 MB: %s", header.Name)
			}
			target, err := secureTarget(destination, header.Name)
			if err != nil {
				return err
			}
			if err := writeExtracted(ctx, reader, target, budget); err != nil {
				return err
			}
		case tar.TypeSymlink, tar.TypeLink:
			// Links are never materialized; this prevents escaping the work directory.
		}
	}
}

func secureTarget(destination, entryName string) (string, error) {
	if entryName == "" || strings.ContainsRune(entryName, '\x00') {
		return "", errors.New("archive contains an invalid path")
	}
	normalized := strings.ReplaceAll(entryName, "\\", "/")
	if strings.HasPrefix(normalized, "/") || filepath.IsAbs(normalized) || filepath.VolumeName(normalized) != "" {
		return "", fmt.Errorf("archive entry escapes destination: %s", entryName)
	}
	target := filepath.Join(destination, filepath.FromSlash(normalized))
	relative, err := filepath.Rel(filepath.Clean(destination), target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) || filepath.IsAbs(relative) {
		return "", fmt.Errorf("archive entry escapes destination: %s", entryName)
	}
	if relative == "." {
		return "", fmt.Errorf("archive entry has no usable file name: %s", entryName)
	}
	return target, nil
}

func writeExtracted(ctx context.Context, input io.Reader, target string, budget *extractBudget) error {
	if budget.files >= MaxExtractedFiles {
		return errors.New("archive contains more than 50000 files")
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		return err
	}
	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("create extracted file: %w", err)
	}
	written, copyErr := copyWithContext(ctx, output, io.LimitReader(input, MaxFileSize+1))
	closeErr := output.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written > MaxFileSize {
		return errors.New("archive entry exceeds 100 MB after decompression")
	}
	budget.files++
	budget.bytes += written
	if budget.bytes > MaxTotalSize {
		return errors.New("archive exceeds the 1 GB decompressed size limit")
	}
	return nil
}

func copyWithContext(ctx context.Context, output io.Writer, input io.Reader) (int64, error) {
	buffer := make([]byte, 128*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		read, readErr := input.Read(buffer)
		if read > 0 {
			written, writeErr := output.Write(buffer[:read])
			total += int64(written)
			if writeErr != nil {
				return total, writeErr
			}
			if written != read {
				return total, io.ErrShortWrite
			}
		}
		if errors.Is(readErr, io.EOF) {
			return total, nil
		}
		if readErr != nil {
			return total, readErr
		}
	}
}
