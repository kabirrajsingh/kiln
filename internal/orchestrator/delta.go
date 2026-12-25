package orchestrator

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
	"github.com/kabirrajsingh/kiln/internal/virtaxclient"
	"github.com/klauspost/compress/zstd"
)

const defaultDeltaChunkBytes = 512 << 10 // 512 KiB per unary ApplyDelta call (fits inside 1 MiB Inside/Call chunk with protobuf overhead)

// BuildDeltaArchive creates a deterministic zstd-compressed tar archive of rootDir,
// skipping .git, .kiln, and .virtax-state directories. Returns archive bytes and SHA-256 hex.
func BuildDeltaArchive(rootDir string, extraFiles map[string][]byte) ([]byte, string, error) {
	var raw bytes.Buffer
	enc, err := zstd.NewWriter(&raw, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, "", fmt.Errorf("zstd writer: %w", err)
	}
	tw := tar.NewWriter(enc)

	type entry struct {
		abs string
		rel string
		fi  fs.FileInfo
	}
	var entries []entry

	if rootDir != "" {
		err = filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, err := filepath.Rel(rootDir, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if rel == "." {
				return nil
			}
			base := filepath.Base(rel)
			if d.IsDir() && (base == ".git" || base == ".kiln" || base == ".virtax-state") {
				return filepath.SkipDir
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			if !fi.Mode().IsRegular() && !fi.IsDir() {
				return nil
			}
			entries = append(entries, entry{abs: path, rel: rel, fi: fi})
			return nil
		})
		if err != nil {
			_ = tw.Close()
			_ = enc.Close()
			return nil, "", fmt.Errorf("walk %s: %w", rootDir, err)
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].rel < entries[j].rel })

	for _, e := range entries {
		hdr := &tar.Header{
			Name: e.rel,
			Mode: int64(e.fi.Mode().Perm()),
		}
		if e.fi.IsDir() {
			hdr.Typeflag = tar.TypeDir
			hdr.Name = strings.TrimSuffix(hdr.Name, "/") + "/"
			if err := tw.WriteHeader(hdr); err != nil {
				_ = tw.Close()
				_ = enc.Close()
				return nil, "", err
			}
			continue
		}
		hdr.Typeflag = tar.TypeReg
		hdr.Size = e.fi.Size()
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = enc.Close()
			return nil, "", err
		}
		f, err := os.Open(e.abs)
		if err != nil {
			_ = tw.Close()
			_ = enc.Close()
			return nil, "", err
		}
		_, copyErr := io.Copy(tw, f)
		_ = f.Close()
		if copyErr != nil {
			_ = tw.Close()
			_ = enc.Close()
			return nil, "", copyErr
		}
	}

	// Extra injected files (e.g., pre-built static binary into bin/inventorysvc)
	extraKeys := make([]string, 0, len(extraFiles))
	for k := range extraFiles {
		extraKeys = append(extraKeys, k)
	}
	sort.Strings(extraKeys)
	for _, k := range extraKeys {
		data := extraFiles[k]
		rel := strings.TrimPrefix(filepath.ToSlash(k), "/")
		mode := int64(0o644)
		if strings.HasPrefix(rel, "bin/") || strings.HasSuffix(rel, ".sh") {
			mode = 0o755
		}
		hdr := &tar.Header{
			Name:     rel,
			Typeflag: tar.TypeReg,
			Mode:     mode,
			Size:     int64(len(data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = enc.Close()
			return nil, "", err
		}
		if _, err := tw.Write(data); err != nil {
			_ = tw.Close()
			_ = enc.Close()
			return nil, "", err
		}
	}

	if err := tw.Close(); err != nil {
		_ = enc.Close()
		return nil, "", err
	}
	if err := enc.Close(); err != nil {
		return nil, "", err
	}

	out := raw.Bytes()
	sum := sha256.Sum256(out)
	return out, hex.EncodeToString(sum[:]), nil
}

// PushDelta splits a zstd tar archive into sequential unary ApplyDelta RPC calls
// over Virtax's Inside/Call stream into the machine's kiln-guest service.
func PushDelta(
	ctx context.Context,
	vc *virtaxclient.Client,
	machineID, guestService, transferID, targetDir string,
	resetDir bool,
	archive []byte,
	shaHex string,
) (*guestv1.ApplyDeltaReply, error) {
	if len(archive) == 0 {
		return nil, fmt.Errorf("empty delta archive")
	}
	totalChunks := uint32((len(archive) + defaultDeltaChunkBytes - 1) / defaultDeltaChunkBytes)
	var last *guestv1.ApplyDeltaReply
	for i := uint32(0); i < totalChunks; i++ {
		start := int(i) * defaultDeltaChunkBytes
		end := start + defaultDeltaChunkBytes
		if end > len(archive) {
			end = len(archive)
		}
		req := &guestv1.ApplyDeltaRequest{
			TransferId:     transferID,
			ChunkIndex:     i,
			TotalChunks:    totalChunks,
			TargetDir:      targetDir,
			ResetDir:       resetDir && i == 0,
			ExpectedSha256: shaHex,
			Data:           archive[start:end],
		}
		var resp guestv1.ApplyDeltaReply
		if err := vc.CallGuestService(ctx, machineID, guestService, "/kiln.guest.v1.Runner/ApplyDelta", req, &resp); err != nil {
			return nil, fmt.Errorf("ApplyDelta chunk %d/%d on %s: %w", i+1, totalChunks, machineID, err)
		}
		last = &resp
	}
	return last, nil
}
