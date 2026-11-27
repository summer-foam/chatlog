package decrypt

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/pbkdf2"

	"github.com/sjzar/chatlog/internal/wechat/decrypt/common"
	"github.com/sjzar/chatlog/internal/wechat/decrypt/windows"
)

func buildValidatorTestPage(encKey, salt []byte) []byte {
	const pageSize = 4096
	page := make([]byte, pageSize)
	copy(page[:common.SaltSize], salt)

	dataEnd := pageSize - 80 + common.IVSize
	for i := common.SaltSize; i < dataEnd; i++ {
		page[i] = byte(i*17 + 3)
	}
	for i := dataEnd; i < pageSize; i++ {
		page[i] = byte(i * 29)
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

func TestValidatorMultiDatabase(t *testing.T) {
	dataDir := t.TempDir()
	messageDir := filepath.Join(dataDir, "db_storage", "message")
	contactDir := filepath.Join(dataDir, "db_storage", "contact")
	if err := os.MkdirAll(messageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(contactDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 主消息库使用 passphrase，联系人库使用自己的原始密钥（模拟 4.1+ 每库一把密钥）
	messageSalt := bytes.Repeat([]byte{0x11}, common.SaltSize)
	passphrase := bytes.Repeat([]byte{0x24}, common.KeySize)
	messageEncKey := pbkdf2.Key(passphrase, messageSalt, windows.V4IterCount, common.KeySize, sha512.New)

	contactSalt := bytes.Repeat([]byte{0x33}, common.SaltSize)
	contactKey := bytes.Repeat([]byte{0x55}, common.KeySize)

	if err := os.WriteFile(filepath.Join(messageDir, "message_0.db"), buildValidatorTestPage(messageEncKey, messageSalt), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(contactDir, "contact.db"), buildValidatorTestPage(contactKey, contactSalt), 0o644); err != nil {
		t.Fatal(err)
	}

	validator, err := NewValidator("windows", 4, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(validator.Targets()) != 2 {
		t.Fatalf("targets = %d, want 2", len(validator.Targets()))
	}
	if validator.Targets()[0].Rel != "message/message_0.db" {
		t.Fatalf("primary target = %s", validator.Targets()[0].Rel)
	}

	if rel, ok := validator.ValidatePassphrase(passphrase); !ok || rel != "message/message_0.db" {
		t.Fatalf("ValidatePassphrase = %s, %v", rel, ok)
	}
	if rel, ok := validator.ValidateRawAny(contactKey); !ok || rel != "contact/contact.db" {
		t.Fatalf("ValidateRawAny = %s, %v", rel, ok)
	}
	if _, ok := validator.ValidateRawAny(passphrase); ok {
		t.Fatal("passphrase must not match as raw key")
	}

	rel, mode, ok := validator.ValidateAny(contactKey)
	if !ok || mode != ModeRaw || rel != "contact/contact.db" {
		t.Fatalf("ValidateAny = %s, %s, %v", rel, mode, ok)
	}
}

func TestValidatorDBStorageRoot(t *testing.T) {
	// 调用方直接传 db_storage 时，favorite.db 不能被媒体目录规则误跳过
	dataDir := filepath.Join(t.TempDir(), "db_storage")
	files := map[string][]byte{
		"message/message_0.db": buildValidatorTestPage(
			bytes.Repeat([]byte{0x61}, common.KeySize),
			bytes.Repeat([]byte{0x62}, common.SaltSize),
		),
		"favorite/favorite.db": buildValidatorTestPage(
			bytes.Repeat([]byte{0x63}, common.KeySize),
			bytes.Repeat([]byte{0x64}, common.SaltSize),
		),
	}
	for rel, data := range files {
		path := filepath.Join(dataDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	validator, err := NewValidator("windows", 4, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(validator.Targets()) != 2 {
		t.Fatalf("targets = %d, want 2", len(validator.Targets()))
	}
	if validator.Targets()[0].Rel != "message/message_0.db" {
		t.Fatalf("primary target = %s", validator.Targets()[0].Rel)
	}
	found := false
	for _, target := range validator.Targets() {
		if target.Rel == "favorite/favorite.db" {
			found = true
		}
	}
	if !found {
		t.Fatal("favorite/favorite.db should not be pruned")
	}
}

func TestSplitKeys(t *testing.T) {
	key1 := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	key2 := "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
	salt := "aabbccddeeff00112233445566778899"

	got := SplitKeys(key1 + ",\n" + key2 + "; " + key1)
	if len(got) != 2 || got[0] != key1 || got[1] != key2 {
		t.Fatalf("SplitKeys = %#v", got)
	}
	if JoinKeys(got) != key1+","+key2 {
		t.Fatalf("JoinKeys = %s", JoinKeys(got))
	}

	// 第三方工具常见格式：x'<64 hex key><32 hex salt>'、x'<key>'、大写
	formats := SplitKeys("x'" + key1 + salt + "' X'" + strings.ToUpper(key2) + "'")
	if len(formats) != 2 || formats[0] != key1 || formats[1] != key2 {
		t.Fatalf("SplitKeys(formats) = %#v", formats)
	}

	// 16 字节密钥（32 hex）不是数据密钥，必须拒绝
	if got := SplitKeys(strings.Repeat("ab", 16)); len(got) != 0 {
		t.Fatalf("SplitKeys(16-byte) = %#v", got)
	}
	if got := SplitKeys("not-a-key"); len(got) != 0 {
		t.Fatalf("SplitKeys(invalid) = %#v", got)
	}
}
