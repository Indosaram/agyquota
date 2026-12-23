package atomicfile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

const (
	testFrameSize   = 16 * 1024
	testHeaderSize  = 16
	testTrailerSize = 4
)

func assertDirEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	got := make([]string, len(entries))
	for i, e := range entries {
		got[i] = e.Name()
	}
	slices.Sort(got)
	wantSorted := slices.Clone(want)
	slices.Sort(wantSorted)
	if !slices.Equal(got, wantSorted) {
		t.Fatalf("dir %q entries = %v, want %v", dir, got, wantSorted)
	}
}

func makeFrame(writerID, seq uint64) []byte {
	buf := make([]byte, testFrameSize)
	binary.BigEndian.PutUint64(buf[0:8], writerID)
	binary.BigEndian.PutUint64(buf[8:16], seq)
	payloadEnd := testFrameSize - testTrailerSize
	for i := testHeaderSize; i < payloadEnd; i++ {
		buf[i] = byte((writerID*7 + seq*13 + uint64(i)*31) & 0xff)
	}
	sum := crc32.ChecksumIEEE(buf[:payloadEnd])
	binary.BigEndian.PutUint32(buf[payloadEnd:], sum)
	return buf
}

func validateFrame(data []byte) error {
	if len(data) != testFrameSize {
		return fmt.Errorf("frame length = %d, want %d", len(data), testFrameSize)
	}
	payloadEnd := testFrameSize - testTrailerSize
	wantSum := binary.BigEndian.Uint32(data[payloadEnd:])
	if gotSum := crc32.ChecksumIEEE(data[:payloadEnd]); gotSum != wantSum {
		return fmt.Errorf("crc32 = %08x, want %08x", gotSum, wantSum)
	}
	writerID := binary.BigEndian.Uint64(data[0:8])
	seq := binary.BigEndian.Uint64(data[8:16])
	for i := testHeaderSize; i < payloadEnd; i++ {
		want := byte((writerID*7 + seq*13 + uint64(i)*31) & 0xff)
		if data[i] != want {
			return fmt.Errorf("byte[%d] = %02x, want %02x (writer=%d seq=%d)", i, data[i], want, writerID, seq)
		}
	}
	return nil
}

func TestWriteFilePermissionsAndContent(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		perm os.FileMode
	}{
		{name: "private_0600", data: []byte(`{"token":"secret"}`), perm: 0o600},
		{name: "group_read_0640", data: []byte("config-data"), perm: 0o640},
		{name: "world_read_0644", data: []byte("public-plist"), perm: 0o644},
		{name: "empty_0600", data: []byte{}, perm: 0o600},
		{name: "binary_0600", data: []byte{0x00, 0x01, 0xff, 0x7f, 0x80}, perm: 0o600},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "target.dat")

			if err := WriteFile(path, tc.data, tc.perm); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}

			info, err := os.Lstat(path)
			if err != nil {
				t.Fatalf("Lstat: %v", err)
			}
			if !info.Mode().IsRegular() {
				t.Fatalf("mode = %v, want regular file", info.Mode())
			}
			if got := info.Mode().Perm(); got != tc.perm {
				t.Fatalf("perm = %04o, want %04o", got, tc.perm)
			}

			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("content = %q, want %q", got, tc.data)
			}

			assertDirEntries(t, dir, "target.dat")
		})
	}
}

func TestWriteFileAtomicReplaceExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	oldData := []byte("old-content-significantly-longer-than-replacement")
	if err := os.WriteFile(path, oldData, 0o644); err != nil {
		t.Fatalf("seed WriteFile: %v", err)
	}
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat before: %v", err)
	}

	newData := []byte("short")
	if err := WriteFile(path, newData, 0o600); err != nil {
		t.Fatalf("WriteFile replace: %v", err)
	}
	after, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat after: %v", err)
	}
	if !after.Mode().IsRegular() {
		t.Fatalf("mode = %v, want regular file", after.Mode())
	}
	if got := after.Mode().Perm(); got != 0o600 {
		t.Fatalf("perm = %04o, want 0600", got)
	}
	if os.SameFile(before, after) {
		t.Fatalf("expected atomic rename to replace file entry with a new inode")
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, newData) {
		t.Fatalf("content = %q, want %q", got, newData)
	}

	assertDirEntries(t, dir, "state.json")
}

func TestWriteFileCreatesParentDirs(t *testing.T) {
	root := t.TempDir()
	parent1 := filepath.Join(root, "nested")
	parent2 := filepath.Join(parent1, "deep")
	path := filepath.Join(parent2, "token.json")
	want := []byte("created-with-parents")

	if err := WriteFile(path, want, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	for _, dir := range []string{parent1, parent2} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("Stat(%q): %v", dir, err)
		}
		if !info.IsDir() {
			t.Fatalf("%q is not a directory", dir)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Fatalf("dir %q perm = %04o, want 0700", dir, got)
		}
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("content = %q, want %q", got, want)
	}

	assertDirEntries(t, parent2, "token.json")
}

func TestWriteFileOverwritesSymlinkWithRegularFile(t *testing.T) {
	t.Run("live_symlink_preserves_target", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real-target.txt")
		link := filepath.Join(dir, "link.txt")
		sentinel := []byte("do-not-modify")

		if err := os.WriteFile(target, sentinel, 0o644); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		pre, err := os.Lstat(link)
		if err != nil {
			t.Fatalf("Lstat pre: %v", err)
		}
		if pre.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("expected symlink before WriteFile, got %v", pre.Mode())
		}

		replacement := []byte("new-regular-file")
		if err := WriteFile(link, replacement, 0o600); err != nil {
			t.Fatalf("WriteFile over symlink: %v", err)
		}

		post, err := os.Lstat(link)
		if err != nil {
			t.Fatalf("Lstat post: %v", err)
		}
		if post.Mode()&os.ModeSymlink != 0 || !post.Mode().IsRegular() {
			t.Fatalf("post mode = %v, want regular file (not symlink)", post.Mode())
		}
		if got := post.Mode().Perm(); got != 0o600 {
			t.Fatalf("post perm = %04o, want 0600", got)
		}

		gotLink, err := os.ReadFile(link)
		if err != nil {
			t.Fatalf("ReadFile link: %v", err)
		}
		if !bytes.Equal(gotLink, replacement) {
			t.Fatalf("link content = %q, want %q", gotLink, replacement)
		}

		gotTarget, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("ReadFile target: %v", err)
		}
		if !bytes.Equal(gotTarget, sentinel) {
			t.Fatalf("target content = %q, want untouched %q", gotTarget, sentinel)
		}
		targetInfo, err := os.Lstat(target)
		if err != nil {
			t.Fatalf("Lstat target: %v", err)
		}
		if got := targetInfo.Mode().Perm(); got != 0o644 {
			t.Fatalf("target perm = %04o, want untouched 0644", got)
		}

		assertDirEntries(t, dir, "link.txt", "real-target.txt")
	})

	t.Run("dangling_symlink", func(t *testing.T) {
		dir := t.TempDir()
		missingTarget := filepath.Join(dir, "does-not-exist.txt")
		link := filepath.Join(dir, "dangling.txt")

		if err := os.Symlink(missingTarget, link); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if err := WriteFile(link, []byte("solid"), 0o600); err != nil {
			t.Fatalf("WriteFile over dangling symlink: %v", err)
		}

		post, err := os.Lstat(link)
		if err != nil {
			t.Fatalf("Lstat post: %v", err)
		}
		if post.Mode()&os.ModeSymlink != 0 || !post.Mode().IsRegular() {
			t.Fatalf("post mode = %v, want regular file", post.Mode())
		}
		if got := post.Mode().Perm(); got != 0o600 {
			t.Fatalf("post perm = %04o, want 0600", got)
		}
		if _, err := os.Lstat(missingTarget); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("dangling target Lstat err = %v, want ErrNotExist", err)
		}
		got, err := os.ReadFile(link)
		if err != nil {
			t.Fatalf("ReadFile link: %v", err)
		}
		if !bytes.Equal(got, []byte("solid")) {
			t.Fatalf("link content = %q, want %q", got, "solid")
		}

		assertDirEntries(t, dir, "dangling.txt")
	})
}

func TestWriteFileReadOnlyDirPreservesOriginal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses read-only directory permissions")
	}

	dir := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	path := filepath.Join(dir, "original.json")
	original := []byte("original-content")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatalf("seed WriteFile: %v", err)
	}

	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("Chmod 0500: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700)
	})

	if err := WriteFile(path, []byte("should-fail"), 0o600); err == nil {
		t.Fatalf("WriteFile in read-only directory succeeded, want error")
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile original: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("original content = %q, want %q", got, original)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat original: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("original perm = %04o, want 0600", got)
	}

	assertDirEntries(t, dir, "original.json")
}

func TestWriteFileFailurePreservesExistingAndCleansTemp(t *testing.T) {
	t.Run("target_is_nonempty_dir_rename_fails", func(t *testing.T) {
		dir := t.TempDir()
		targetDir := filepath.Join(dir, "target")
		if err := os.Mkdir(targetDir, 0o700); err != nil {
			t.Fatalf("Mkdir target: %v", err)
		}
		inner := filepath.Join(targetDir, "keep.txt")
		keep := []byte("keep-me")
		if err := os.WriteFile(inner, keep, 0o600); err != nil {
			t.Fatalf("write inner: %v", err)
		}

		if err := WriteFile(targetDir, []byte("overwrite-dir"), 0o600); err == nil {
			t.Fatalf("WriteFile onto non-empty dir succeeded, want error")
		}

		got, err := os.ReadFile(inner)
		if err != nil {
			t.Fatalf("ReadFile inner: %v", err)
		}
		if !bytes.Equal(got, keep) {
			t.Fatalf("inner content = %q, want %q", got, keep)
		}

		assertDirEntries(t, dir, "target")
	})

	t.Run("parent_is_regular_file_mkdir_fails", func(t *testing.T) {
		dir := t.TempDir()
		blocker := filepath.Join(dir, "blocker")
		sentinel := []byte("file-not-dir")
		if err := os.WriteFile(blocker, sentinel, 0o600); err != nil {
			t.Fatalf("write blocker: %v", err)
		}

		if err := WriteFile(filepath.Join(blocker, "child.txt"), []byte("data"), 0o600); err == nil {
			t.Fatalf("WriteFile under regular file succeeded, want error")
		}

		got, err := os.ReadFile(blocker)
		if err != nil {
			t.Fatalf("ReadFile blocker: %v", err)
		}
		if !bytes.Equal(got, sentinel) {
			t.Fatalf("blocker content = %q, want %q", got, sentinel)
		}

		assertDirEntries(t, dir, "blocker")
	})
}

func TestWriteFileConcurrentReadersNeverSeePartialContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "concurrent.bin")

	if err := WriteFile(path, makeFrame(0, 0), 0o600); err != nil {
		t.Fatalf("seed WriteFile: %v", err)
	}

	const (
		numWriters        = 4
		writesPerWriter   = 40
		numReaders        = 4
		minReadsPerReader = 40
	)

	var (
		readyWG    sync.WaitGroup
		writersWG  sync.WaitGroup
		readersWG  sync.WaitGroup
		totalReads atomic.Int64
	)
	start := make(chan struct{})
	writersDone := make(chan struct{})
	errCh := make(chan error, numWriters+numReaders)

	readyWG.Add(numWriters + numReaders)

	for w := range numWriters {
		writersWG.Add(1)
		go func(writerID uint64) {
			defer writersWG.Done()
			readyWG.Done()
			<-start
			for seq := range uint64(writesPerWriter) {
				if err := WriteFile(path, makeFrame(writerID+1, seq+1), 0o600); err != nil {
					errCh <- fmt.Errorf("writer %d seq %d: %w", writerID+1, seq+1, err)
					return
				}
			}
		}(uint64(w))
	}

	for r := range numReaders {
		readersWG.Add(1)
		go func(readerID int) {
			defer readersWG.Done()
			readyWG.Done()
			<-start
			for reads := 0; ; reads++ {
				data, err := os.ReadFile(path)
				if err != nil {
					errCh <- fmt.Errorf("reader %d read %d: %w", readerID, reads, err)
					return
				}
				if err := validateFrame(data); err != nil {
					errCh <- fmt.Errorf("reader %d read %d: %w", readerID, reads, err)
					return
				}
				totalReads.Add(1)
				if reads+1 >= minReadsPerReader {
					select {
					case <-writersDone:
						return
					default:
					}
				}
			}
		}(r)
	}

	readyWG.Wait()
	close(start)

	writersWG.Wait()
	close(writersDone)
	readersWG.Wait()
	close(errCh)

	for err := range errCh {
		t.Error(err)
	}
	if t.Failed() {
		t.FailNow()
	}

	if got := totalReads.Load(); got < numReaders*minReadsPerReader {
		t.Fatalf("totalReads = %d, want >= %d", got, numReaders*minReadsPerReader)
	}

	finalData, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("final ReadFile: %v", err)
	}
	if err := validateFrame(finalData); err != nil {
		t.Fatalf("final frame invalid: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("final Lstat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("final perm = %04o, want 0600", got)
	}

	assertDirEntries(t, dir, "concurrent.bin")
}
