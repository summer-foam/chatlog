package wechat

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/crypto/pbkdf2"

	"github.com/sjzar/chatlog/internal/wechat/decrypt/common"
)

type testConfig struct {
	dataDir  string
	workDir  string
	dataKey  string
	platform string
	version  int
}

func (c *testConfig) GetDataKey() string  { return c.dataKey }
func (c *testConfig) GetDataDir() string  { return c.dataDir }
func (c *testConfig) GetWorkDir() string  { return c.workDir }
func (c *testConfig) GetPlatform() string { return c.platform }
func (c *testConfig) GetVersion() int     { return c.version }

// buildEncryptedDB 构造可直接交给 V4Decryptor 解密的 SQLCipher v4 库。
func buildEncryptedDB(pages [][]byte, encKey, salt []byte) []byte {
	macKey := pbkdf2.Key(encKey, common.XorBytes(salt, 0x3a), 2, common.KeySize, sha512.New)
	out := make([]byte, 0, len(pages)*4096)

	for pageNo, plain := range pages {
		page := make([]byte, 4096)
		iv := bytes.Repeat([]byte{byte(pageNo + 1)}, common.IVSize)

		block, err := aes.NewCipher(encKey)
		if err != nil {
			panic(err)
		}

		var macData []byte
		if pageNo == 0 {
			copy(page[:common.SaltSize], salt)
			cipher.NewCBCEncrypter(block, iv).CryptBlocks(page[common.SaltSize:4096-80], plain[common.SaltSize:4096-80])
			copy(page[4096-80:4096-80+common.IVSize], iv)
			macData = page[common.SaltSize : 4096-80+common.IVSize]
		} else {
			cipher.NewCBCEncrypter(block, iv).CryptBlocks(page[:4096-80], plain[:4096-80])
			copy(page[4096-80:4096-80+common.IVSize], iv)
			macData = page[:4096-80+common.IVSize]
		}

		mac := hmac.New(sha512.New, macKey)
		mac.Write(macData)
		pageNoBytes := make([]byte, 4)
		binary.LittleEndian.PutUint32(pageNoBytes, uint32(pageNo+1))
		mac.Write(pageNoBytes)
		copy(page[4096-64:], mac.Sum(nil))

		out = append(out, page...)
	}

	return out
}

func testPages() [][]byte {
	pages := make([][]byte, 2)
	for pageNo := range pages {
		pages[pageNo] = make([]byte, 4096)
		for i := range pages[pageNo] {
			pages[pageNo][i] = byte(i*13 + pageNo*7 + 1)
		}
	}
	copy(pages[0][:16], []byte(common.SQLiteHeader))
	return pages
}

func setupService(t *testing.T, keyHex string) (*Service, string, string) {
	t.Helper()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	workDir := filepath.Join(root, "work")
	if err := os.MkdirAll(filepath.Join(dataDir, "db_storage", "message"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &testConfig{dataDir: dataDir, workDir: workDir, dataKey: keyHex, platform: "windows", version: 4}
	return NewService(cfg), dataDir, workDir
}

func TestDecryptDBFileMultiKey(t *testing.T) {
	key1 := bytes.Repeat([]byte{0x21}, common.KeySize)
	key2 := bytes.Repeat([]byte{0x42}, common.KeySize)
	salt := bytes.Repeat([]byte{0x63}, common.SaltSize)
	pages := testPages()

	service, dataDir, workDir := setupService(t, hex.EncodeToString(key1)+","+hex.EncodeToString(key2))
	dbPath := filepath.Join(dataDir, "db_storage", "message", "message_0.db")
	if err := os.WriteFile(dbPath, buildEncryptedDB(pages, key2, salt), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := service.DecryptDBFile(dbPath); err != nil {
		t.Fatalf("DecryptDBFile: %v", err)
	}

	output := filepath.Join(workDir, "db_storage", "message", "message_0.db")
	got, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 8192 {
		t.Fatalf("output size = %d", len(got))
	}
	if !bytes.Equal(got[:16], []byte(common.SQLiteHeader)) {
		t.Fatal("sqlite header not restored")
	}
	if !bytes.Equal(got[16:4016], pages[0][16:4016]) {
		t.Fatal("page 1 body mismatch")
	}
	if !bytes.Equal(got[4096:4096+4016], pages[1][:4016]) {
		t.Fatal("page 2 body mismatch")
	}
}

func TestDecryptDBFileWrongKeyLeavesNoFile(t *testing.T) {
	key1 := bytes.Repeat([]byte{0x21}, common.KeySize)
	key2 := bytes.Repeat([]byte{0x42}, common.KeySize)
	salt := bytes.Repeat([]byte{0x63}, common.SaltSize)

	service, dataDir, workDir := setupService(t, hex.EncodeToString(key1))
	dbPath := filepath.Join(dataDir, "db_storage", "message", "message_0.db")
	if err := os.WriteFile(dbPath, buildEncryptedDB(testPages(), key2, salt), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := service.DecryptDBFile(dbPath); err == nil {
		t.Fatal("expected error with wrong key")
	}

	output := filepath.Join(workDir, "db_storage", "message", "message_0.db")
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("output should not exist, stat err = %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(output))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}

func TestDecryptDBFileAlreadyDecrypted(t *testing.T) {
	service, dataDir, workDir := setupService(t, hex.EncodeToString(bytes.Repeat([]byte{0x21}, common.KeySize)))

	plain := make([]byte, 4096)
	copy(plain[:16], []byte(common.SQLiteHeader))
	dbPath := filepath.Join(dataDir, "db_storage", "message", "message_0.db")
	if err := os.WriteFile(dbPath, plain, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := service.DecryptDBFile(dbPath); err != nil {
		t.Fatalf("DecryptDBFile: %v", err)
	}

	output := filepath.Join(workDir, "db_storage", "message", "message_0.db")
	got, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("already decrypted file should be copied as-is")
	}
}

func TestDecryptDBFileConcurrent(t *testing.T) {
	key := bytes.Repeat([]byte{0x21}, common.KeySize)
	salt := bytes.Repeat([]byte{0x63}, common.SaltSize)

	service, dataDir, workDir := setupService(t, hex.EncodeToString(key))
	dbPath := filepath.Join(dataDir, "db_storage", "message", "message_0.db")
	if err := os.WriteFile(dbPath, buildEncryptedDB(testPages(), key, salt), 0o644); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- service.DecryptDBFile(dbPath)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent decrypt: %v", err)
		}
	}

	got, err := os.ReadFile(filepath.Join(workDir, "db_storage", "message", "message_0.db"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 8192 || !bytes.Equal(got[:16], []byte(common.SQLiteHeader)) {
		t.Fatal("concurrent decrypt produced invalid output")
	}
}
