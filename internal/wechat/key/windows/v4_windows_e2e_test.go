//go:build windows

package windows_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/crypto/pbkdf2"

	"github.com/sjzar/chatlog/internal/wechat/decrypt"
	"github.com/sjzar/chatlog/internal/wechat/decrypt/common"
	"github.com/sjzar/chatlog/internal/wechat/key/windows"
	"github.com/sjzar/chatlog/internal/wechat/model"
)

const (
	helperNeedleOffset = 0x1000
	helperNodeOffset   = 0x2000
	helperConfigOffset = 0x3000
	helperBlobOffset   = 0x4000
	helperMemSize      = 1 << 20
)

// helperConfigCipherMask 与 windows 包内的掩码保持一致
var helperConfigCipherMask = []byte{
	0xd2, 0xc7, 0x44, 0x24, 0x58, 0x02, 0x00, 0x00,
	0x00, 0x48, 0x89, 0x44, 0x24, 0x50, 0x48, 0x8b,
	0x45, 0x00, 0x48, 0x84, 0x4c, 0x24, 0x48, 0x48,
	0x89, 0x44, 0x25, 0x40, 0x48, 0x58, 0x4c, 0x24,
}

var helperKeepAlive []byte

// TestV4ScanHelperProcess 不是普通测试，而是被子进程调用后构造伪造的
// Config.Cipher 内存结构并挂起，供父进程扫描验证。
func TestV4ScanHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_V4_HELPER") != "1" {
		return
	}

	mode := os.Getenv("V4_HELPER_MODE")
	keyHex := os.Getenv("V4_HELPER_KEY")
	saltHex := os.Getenv("V4_HELPER_SALT")

	mem := make([]byte, helperMemSize)
	base := uintptr(unsafe.Pointer(&mem[0]))

	switch mode {
	case "hex":
		copy(mem[0x100:], "x'"+keyHex+"'")
	case "salt":
		saltBytes, err := hex.DecodeString(saltHex)
		if err != nil {
			t.Fatalf("decode salt: %v", err)
		}
		keyBytes, err := hex.DecodeString(keyHex)
		if err != nil {
			t.Fatalf("decode key: %v", err)
		}
		copy(mem[0x5000:], saltBytes)
		copy(mem[0x5080:], keyBytes)
	case "config":
		needle := []byte(windows.ConfigCipherNeedle)
		copy(mem[helperNeedleOffset:], needle)

		needleAddr := uint64(base + helperNeedleOffset)
		qaddrOffset := helperNodeOffset + 0x10
		putU64(mem, qaddrOffset+0x00, needleAddr)
		putU64(mem, qaddrOffset+0x08, uint64(len(needle)))
		// node[0x10]/[0x18] 与 qaddr 处的内容重叠，正好满足扫描器的校验
		putU64(mem, helperNodeOffset+0x28, uint64(base+helperConfigOffset))

		objOffset := helperConfigOffset + 0x88
		blob := xorRepeat([]byte("x'"+keyHex+saltHex+"'"), helperConfigCipherMask)
		copy(mem[helperBlobOffset:], blob)
		putU64(mem, objOffset+0x08, uint64(base+helperBlobOffset))
		putU64(mem, objOffset+0x10, uint64(len(blob)))
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}

	helperKeepAlive = mem

	pidFile := os.Getenv("V4_HELPER_PIDFILE")
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		t.Fatalf("write pid file: %v", err)
	}

	for {
		time.Sleep(time.Hour)
	}
}

func putU64(data []byte, offset int, value uint64) {
	binary.LittleEndian.PutUint64(data[offset:offset+8], value)
}

func xorRepeat(data, mask []byte) []byte {
	result := make([]byte, len(data))
	for i := range data {
		result[i] = data[i] ^ mask[i%len(mask)]
	}
	return result
}

func startHelper(t *testing.T, mode string, key, salt []byte) uint32 {
	t.Helper()

	pidFile := filepath.Join(t.TempDir(), "helper.pid")
	cmd := exec.Command(os.Args[0], "-test.run=TestV4ScanHelperProcess", "-test.v=false")
	cmd.Env = append(os.Environ(),
		"GO_WANT_V4_HELPER=1",
		"V4_HELPER_MODE="+mode,
		"V4_HELPER_KEY="+hex.EncodeToString(key),
		"V4_HELPER_SALT="+hex.EncodeToString(salt),
		"V4_HELPER_PIDFILE="+pidFile,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(pidFile)
		if err == nil && len(data) > 0 {
			pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
			if err != nil {
				t.Fatalf("parse helper pid: %v", err)
			}
			return uint32(pid)
		}
		time.Sleep(20 * time.Millisecond)
	}

	t.Fatal("helper process did not start in time")
	return 0
}

func buildRawKeyPage(encKey, salt []byte) []byte {
	const pageSize = 4096
	page := make([]byte, pageSize)
	copy(page[:common.SaltSize], salt)

	dataEnd := pageSize - 80 + common.IVSize
	for i := common.SaltSize; i < dataEnd; i++ {
		page[i] = byte(i*19 + 5)
	}
	for i := dataEnd; i < pageSize; i++ {
		page[i] = byte(i * 23)
	}

	macKey := pbkdf2.Key(encKey, common.XorBytes(salt, 0x3a), 2, common.KeySize, sha512.New)
	mac := hmac.New(sha512.New, macKey)
	mac.Write(page[common.SaltSize:dataEnd])
	pageNo := make([]byte, 4)
	binary.LittleEndian.PutUint32(pageNo, 1)
	mac.Write(pageNo)
	copy(page[pageSize-64:], mac.Sum(nil))

	return page
}

func prepareValidator(t *testing.T, key, salt []byte) *decrypt.Validator {
	t.Helper()

	dataDir := t.TempDir()
	messageDir := filepath.Join(dataDir, "db_storage", "message")
	if err := os.MkdirAll(messageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(messageDir, "message_0.db"), buildRawKeyPage(key, salt), 0o644); err != nil {
		t.Fatal(err)
	}

	validator, err := decrypt.NewValidator("windows", 4, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	return validator
}

func testKey(seed int) []byte {
	key := make([]byte, common.KeySize)
	for i := range key {
		key[i] = byte(seed + i*7)
	}
	return key
}

func testSalt(seed int) []byte {
	salt := make([]byte, common.SaltSize)
	for i := range salt {
		salt[i] = byte(seed + i*11)
	}
	return salt
}

func TestV4ExtractorConfigCipherScan(t *testing.T) {
	key := testKey(1)
	salt := testSalt(2)

	validator := prepareValidator(t, key, salt)
	pid := startHelper(t, "config", key, salt)

	extractor := windows.NewV4Extractor()
	extractor.SetValidate(validator)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	dataKey, _, err := extractor.Extract(ctx, &model.Process{
		PID:         pid,
		Status:      model.StatusOnline,
		Version:     4,
		FullVersion: "4.2.0.13",
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if !strings.Contains(dataKey, hex.EncodeToString(key)) {
		t.Fatalf("dataKey = %q, want key %s", dataKey, hex.EncodeToString(key))
	}
}

func TestV4ExtractorSaltAnchoredScan(t *testing.T) {
	key := testKey(5)
	salt := testSalt(6)

	validator := prepareValidator(t, key, salt)
	pid := startHelper(t, "salt", key, salt)

	extractor := windows.NewV4Extractor()
	extractor.SetValidate(validator)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	dataKey, _, err := extractor.Extract(ctx, &model.Process{
		PID:         pid,
		Status:      model.StatusOnline,
		Version:     4,
		FullVersion: "4.2.0.13",
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if !strings.Contains(dataKey, hex.EncodeToString(key)) {
		t.Fatalf("dataKey = %q, want key %s", dataKey, hex.EncodeToString(key))
	}
}

func TestV4ExtractorHexLiteralScan(t *testing.T) {
	key := testKey(3)
	salt := testSalt(4)

	validator := prepareValidator(t, key, salt)
	pid := startHelper(t, "hex", key, salt)

	extractor := windows.NewV4Extractor()
	extractor.SetValidate(validator)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	dataKey, _, err := extractor.Extract(ctx, &model.Process{
		PID:         pid,
		Status:      model.StatusOnline,
		Version:     4,
		FullVersion: "4.0.3.36",
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if !strings.Contains(dataKey, hex.EncodeToString(key)) {
		t.Fatalf("dataKey = %q, want key %s", dataKey, hex.EncodeToString(key))
	}
}
