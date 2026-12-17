package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	offsetELFANEW  = 0x3C
	coffHeaderSize = 20
	peSigSize      = 4

	// Offsets relative to the start of the Optional Header
	offOSVersion    = 40 // MajorOperatingSystemVersion (uint16) + MinorOperatingSystemVersion (uint16)
	offSubsystemVer = 48 // MajorSubsystemVersion (uint16) + MinorSubsystemVersion (uint16)
	offCheckSum     = 64 // CheckSum (uint32); same offset in PE32 and PE32+

	optMagicPE32     = 0x10B
	optMagicPE32Plus = 0x20B
)

type versionPair struct {
	Major, Minor uint16
}

func (v versionPair) String() string {
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

// peLayout holds the file offsets needed to patch the headers.
type peLayout struct {
	optHeaderOffset int64
	magic           uint16
}

func locatePE(r io.ReadSeeker) (*peLayout, error) {
	if _, err := r.Seek(offsetELFANEW, io.SeekStart); err != nil {
		return nil, err
	}
	var peOffset int32
	if err := binary.Read(r, binary.LittleEndian, &peOffset); err != nil {
		return nil, fmt.Errorf("reading e_lfanew: %w", err)
	}
	if peOffset <= 0 {
		return nil, fmt.Errorf("invalid e_lfanew offset: %d", peOffset)
	}

	sig := make([]byte, peSigSize)
	if _, err := r.Seek(int64(peOffset), io.SeekStart); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, sig); err != nil {
		return nil, fmt.Errorf("reading PE signature: %w", err)
	}
	if !bytes.Equal(sig, []byte{'P', 'E', 0, 0}) {
		return nil, fmt.Errorf("missing PE signature at offset 0x%X", peOffset)
	}

	optOffset := int64(peOffset) + peSigSize + coffHeaderSize
	var magic uint16
	if _, err := r.Seek(optOffset, io.SeekStart); err != nil {
		return nil, err
	}
	if err := binary.Read(r, binary.LittleEndian, &magic); err != nil {
		return nil, fmt.Errorf("reading optional header magic: %w", err)
	}
	if magic != optMagicPE32 && magic != optMagicPE32Plus {
		return nil, fmt.Errorf("unsupported optional header magic 0x%X", magic)
	}

	return &peLayout{optHeaderOffset: optOffset, magic: magic}, nil
}

func readVersions(f *os.File, layout *peLayout) (osVer, subsysVer versionPair, err error) {
	buf := make([]byte, 16)
	if _, err = f.ReadAt(buf, layout.optHeaderOffset+offOSVersion); err != nil {
		return
	}
	osVer = versionPair{
		Major: binary.LittleEndian.Uint16(buf[0:2]),
		Minor: binary.LittleEndian.Uint16(buf[2:4]),
	}
	subsysVer = versionPair{
		Major: binary.LittleEndian.Uint16(buf[8:10]),
		Minor: binary.LittleEndian.Uint16(buf[10:12]),
	}
	return
}

func readCheckSum(f *os.File, layout *peLayout) (uint32, error) {
	var buf [4]byte
	if _, err := f.ReadAt(buf[:], layout.optHeaderOffset+offCheckSum); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(buf[:]), nil
}

// calculatePEChecksum computes the standard Windows PE header checksum
// (equivalent to Win32 CheckSumMappedFile).
func calculatePEChecksum(f *os.File, checksumOffset int64) (uint32, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	fileSize := info.Size()

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}

	var sum uint32
	var offset int64
	var oddByte byte
	hasOddByte := false
	buf := make([]byte, 64*1024)

	for {
		n, readErr := f.Read(buf)
		if n > 0 {
			chunk := buf[:n]

			// Zero out any bytes overlapping the 4-byte CheckSum field
			for bIdx := range 4 {
				targetPos := checksumOffset + int64(bIdx)
				if targetPos >= offset && targetPos < offset+int64(n) {
					chunk[targetPos-offset] = 0
				}
			}

			// If the previous chunk had a trailing odd byte, pair it with chunk[0]
			if hasOddByte {
				word := uint32(oddByte) | (uint32(chunk[0]) << 8)
				sum += word
				sum = (sum & 0xFFFF) + (sum >> 16)
				chunk = chunk[1:]
				hasOddByte = false
			}

			// Sum all complete 16-bit little-endian words
			i := 0
			for ; i+1 < len(chunk); i += 2 {
				word := uint32(binary.LittleEndian.Uint16(chunk[i : i+2]))
				sum += word
				sum = (sum & 0xFFFF) + (sum >> 16)
			}

			// Save any trailing odd byte for the next chunk (or EOF)
			if i < len(chunk) {
				oddByte = chunk[i]
				hasOddByte = true
			}

			offset += int64(n)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return 0, readErr
		}
	}

	// Flush trailing odd byte if the total file size is odd
	if hasOddByte {
		sum += uint32(oddByte)
		sum = (sum & 0xFFFF) + (sum >> 16)
	}

	// Final carry fold and add 32-bit file size
	sum = (sum & 0xFFFF) + (sum >> 16)
	sum = (sum & 0xFFFF) + (sum >> 16)

	// #nosec G115 -- PE checksum uses the 32-bit file size; truncation is intentional
	return sum + uint32(fileSize), nil
}

func backupFile(path string) (string, error) {
	backupPath := path + ".bak"

	// #nosec G304 -- path is provided by CLI user
	src, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer src.Close()

	info, err := src.Stat()
	if err != nil {
		return "", err
	}

	// #nosec G304 -- backupPath is derived from CLI user path
	dst, err := os.OpenFile(backupPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
	if err != nil {
		return "", fmt.Errorf("creating backup (remove existing .bak to overwrite): %w", err)
	}

	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = os.Remove(backupPath)
		return "", fmt.Errorf("copying to backup: %w", err)
	}

	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(backupPath)
		return "", fmt.Errorf("syncing backup: %w", err)
	}

	if err := dst.Close(); err != nil {
		return "", fmt.Errorf("closing backup: %w", err)
	}

	return backupPath, nil
}

func downgradePE(filePath string, target versionPair, keepBackup bool, checksumOnly bool) error {
	// Parse with debug/pe first to confirm the file is a valid PE image
	pf, err := pe.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to parse PE: %w", err)
	}

	// Read-only PE header handle; close error is non-critical.
	_ = pf.Close()

	// #nosec G304 -- filePath is provided by CLI user
	f, err := os.OpenFile(filePath, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("failed to open file for writing: %w", err)
	}
	defer f.Close()

	layout, err := locatePE(f)
	if err != nil {
		return err
	}

	oldOS, oldSubsys, err := readVersions(f, layout)
	if err != nil {
		return fmt.Errorf("reading current versions: %w", err)
	}
	oldCheckSum, err := readCheckSum(f, layout)
	if err != nil {
		return fmt.Errorf("reading current checksum: %w", err)
	}

	fmt.Printf("Current OS version:        %s\n", oldOS)
	fmt.Printf("Current subsystem version: %s\n", oldSubsys)
	fmt.Printf("Current PE checksum:       0x%08X\n", oldCheckSum)

	if keepBackup {
		bak, err := backupFile(filePath)
		if err != nil {
			return fmt.Errorf("backup failed: %w", err)
		}
		fmt.Printf("Backup written to %s\n", bak)
	}

	if !checksumOnly {
		// Build the 4-byte pattern: major then minor, both little-endian uint16
		patch := make([]byte, 4)
		binary.LittleEndian.PutUint16(patch[0:2], target.Major)
		binary.LittleEndian.PutUint16(patch[2:4], target.Minor)

		if _, err := f.WriteAt(patch, layout.optHeaderOffset+offOSVersion); err != nil {
			return fmt.Errorf("failed writing OS version: %w", err)
		}
		if _, err := f.WriteAt(patch, layout.optHeaderOffset+offSubsystemVer); err != nil {
			return fmt.Errorf("failed writing subsystem version: %w", err)
		}
	}

	// Recalculate and write updated PE CheckSum
	checksumOff := layout.optHeaderOffset + offCheckSum
	newCheckSum, err := calculatePEChecksum(f, checksumOff)
	if err != nil {
		return fmt.Errorf("calculating PE checksum: %w", err)
	}
	var sumBuf [4]byte
	binary.LittleEndian.PutUint32(sumBuf[:], newCheckSum)
	if _, err := f.WriteAt(sumBuf[:], checksumOff); err != nil {
		return fmt.Errorf("failed writing PE checksum: %w", err)
	}

	if err := f.Sync(); err != nil {
		return fmt.Errorf("syncing file: %w", err)
	}

	// Verify the write by reading the values back
	newOS, newSubsys, err := readVersions(f, layout)
	if err != nil {
		return fmt.Errorf("verifying write: %w", err)
	}
	verifiedSum, err := readCheckSum(f, layout)
	if err != nil {
		return fmt.Errorf("verifying checksum: %w", err)
	}
	if !checksumOnly {
		if newOS != target {
			return fmt.Errorf("OS version verification failed: got %s, want %s", newOS, target)
		}
		if newSubsys != target {
			return fmt.Errorf("subsystem version verification failed: got %s, want %s", newSubsys, target)
		}
	}
	if verifiedSum != newCheckSum {
		return fmt.Errorf("PE checksum verification failed: got 0x%08X, want 0x%08X", verifiedSum, newCheckSum)
	}

	if !checksumOnly {
		fmt.Printf("New OS version:            %s\n", newOS)
		fmt.Printf("New subsystem version:     %s\n", newSubsys)
	}
	fmt.Printf("New PE checksum:           0x%08X\n", verifiedSum)
	return nil
}

func parseVersion(s string) (versionPair, error) {
	majorStr, minorStr, ok := strings.Cut(s, ".")
	if !ok || majorStr == "" || minorStr == "" {
		return versionPair{}, fmt.Errorf("version must be in the form major.minor, got %q", s)
	}
	major, err := strconv.ParseUint(majorStr, 10, 4)
	if err != nil {
		return versionPair{}, fmt.Errorf("major version must be 0-15 in %q: %w", s, err)
	}
	minor, err := strconv.ParseUint(minorStr, 10, 4)
	if err != nil {
		return versionPair{}, fmt.Errorf("minor version must be 0-15 in %q: %w", s, err)
	}
	return versionPair{Major: uint16(major), Minor: uint16(minor)}, nil
}

func main() {
	versionFlag := flag.String("version", "6.2", "target version as major.minor")
	checksumOnly := flag.Bool("checksum-only", false, "only recalculate the PE checksum, leaving version fields unchanged")
	noBackup := flag.Bool("no-backup", false, "skip creating a .bak copy of the original file")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [flags] <file.exe>\n", filepath.Base(os.Args[0]))
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}

	// Reject an explicit -version in checksum-only mode, since it has no effect there
	versionSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "version" {
			versionSet = true
		}
	})
	if *checksumOnly && versionSet {
		fmt.Fprintln(os.Stderr, "Error: -version cannot be used with -checksum-only")
		os.Exit(2)
	}

	target, err := parseVersion(*versionFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(2)
	}

	if err := downgradePE(flag.Arg(0), target, !*noBackup, *checksumOnly); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	if *checksumOnly {
		fmt.Printf("Successfully recalculated checksum for %s\n", flag.Arg(0))
	} else {
		fmt.Printf("Successfully patched %s to %s\n", flag.Arg(0), target)
	}
}
