package windows

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/pbkdf2"

	"github.com/sjzar/chatlog/internal/wechat/decrypt/common"
)

// buildTestPage 构造一个只有 HMAC 正确的 SQLCipher v4 首页，用于验证密钥模式。
func buildTestPage(encKey, salt []byte) []byte {
	const pageSize = 4096
	page := make([]byte, pageSize)
	copy(page[:common.SaltSize], salt)

	dataEnd := pageSize - 80 + common.IVSize
	for i := common.SaltSize; i < dataEnd; i++ {
		page[i] = byte(i*31 + 7)
	}
	for i := dataEnd; i < pageSize; i++ {
		page[i] = byte(i * 13)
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

func TestV4DecryptorKeyModes(t *testing.T) {
	salt := bytes.Repeat([]byte{0x11}, common.SaltSize)
	passphrase := bytes.Repeat([]byte{0x24}, common.KeySize)
	encKey := pbkdf2.Key(passphrase, salt, V4IterCount, common.KeySize, sha512.New)

	passphrasePage := buildTestPage(encKey, salt)
	decryptor := NewV4Decryptor()

	if !decryptor.Validate(passphrasePage, passphrase) {
		t.Fatal("passphrase should validate against page derived from it")
	}
	if decryptor.ValidateRaw(passphrasePage, passphrase) {
		t.Fatal("passphrase must not validate as a raw key")
	}
	if !decryptor.ValidateRaw(passphrasePage, encKey) {
		t.Fatal("derived encKey should validate as raw key")
	}
	if decryptor.Validate(passphrasePage, encKey) {
		t.Fatal("raw key must not validate as a passphrase")
	}

	if got, _, err := decryptor.resolveKeys(passphrasePage, passphrase); err != nil || !bytes.Equal(got, encKey) {
		t.Fatalf("resolveKeys(passphrase) = %x, %v; want derived key", got, err)
	}
	if got, _, err := decryptor.resolveKeys(passphrasePage, encKey); err != nil || !bytes.Equal(got, encKey) {
		t.Fatalf("resolveKeys(raw) = %x, %v; want raw key", got, err)
	}

	wrong := bytes.Repeat([]byte{0x7e}, common.KeySize)
	if _, _, err := decryptor.resolveKeys(passphrasePage, wrong); err == nil {
		t.Fatal("wrong key should fail validation")
	}
}

// buildEncryptedPage 构造真正的 SQLCipher v4 加密页，用于验证完整解密路径。
func buildEncryptedPage(plain, encKey, macKey, salt []byte, pageNo int) []byte {
	const pageSize = 4096
	out := make([]byte, pageSize)
	iv := bytes.Repeat([]byte{byte(pageNo + 1)}, common.IVSize)

	block, err := aes.NewCipher(encKey)
	if err != nil {
		panic(err)
	}
	if pageNo == 0 {
		copy(out[:common.SaltSize], salt)
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out[common.SaltSize:pageSize-80], plain[common.SaltSize:pageSize-80])
		macData := out[common.SaltSize : pageSize-80+common.IVSize]
		copy(out[pageSize-80:pageSize-80+common.IVSize], iv)
		mac := hmac.New(sha512.New, macKey)
		mac.Write(macData)
		pageNoBytes := make([]byte, 4)
		binary.LittleEndian.PutUint32(pageNoBytes, uint32(pageNo+1))
		mac.Write(pageNoBytes)
		copy(out[pageSize-64:], mac.Sum(nil))
		return out
	}

	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out[:pageSize-80], plain[:pageSize-80])
	macData := out[:pageSize-80+common.IVSize]
	copy(out[pageSize-80:pageSize-80+common.IVSize], iv)
	mac := hmac.New(sha512.New, macKey)
	mac.Write(macData)
	pageNoBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(pageNoBytes, uint32(pageNo+1))
	mac.Write(pageNoBytes)
	copy(out[pageSize-64:], mac.Sum(nil))
	return out
}

func TestV4DecryptorRoundTrip(t *testing.T) {
	salt := bytes.Repeat([]byte{0x17}, common.SaltSize)
	rawKey := bytes.Repeat([]byte{0x5b}, common.KeySize)
	passphrase := bytes.Repeat([]byte{0x39}, common.KeySize)

	pages := make([][]byte, 2)
	for i := range pages {
		pages[i] = make([]byte, 4096)
		for j := range pages[i] {
			pages[i][j] = byte(j*37 + i*11 + 1)
		}
	}
	copy(pages[0][:16], []byte(common.SQLiteHeader))

	// raw key 模式
	rawMAC := pbkdf2.Key(rawKey, common.XorBytes(salt, 0x3a), 2, common.KeySize, sha512.New)
	rawData := append(buildEncryptedPage(pages[0], rawKey, rawMAC, salt, 0), buildEncryptedPage(pages[1], rawKey, rawMAC, salt, 1)...)

	// passphrase 模式
	derived := pbkdf2.Key(passphrase, salt, V4IterCount, common.KeySize, sha512.New)
	derivedMAC := pbkdf2.Key(derived, common.XorBytes(salt, 0x3a), 2, common.KeySize, sha512.New)
	passData := append(buildEncryptedPage(pages[0], derived, derivedMAC, salt, 0), buildEncryptedPage(pages[1], derived, derivedMAC, salt, 1)...)

	decryptor := NewV4Decryptor()
	for _, tc := range []struct {
		name string
		data []byte
		key  string
	}{
		{"raw", rawData, hex.EncodeToString(rawKey)},
		{"passphrase", passData, hex.EncodeToString(passphrase)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dbPath := filepath.Join(dir, "message_0.db")
			if err := os.WriteFile(dbPath, tc.data, 0o644); err != nil {
				t.Fatal(err)
			}

			var out bytes.Buffer
			if err := decryptor.Decrypt(context.Background(), dbPath, tc.key, &out); err != nil {
				t.Fatalf("Decrypt: %v", err)
			}

			got := out.Bytes()
			if len(got) != 8192 {
				t.Fatalf("output size = %d, want 8192", len(got))
			}
			if !bytes.Equal(got[:16], []byte(common.SQLiteHeader)) {
				t.Fatal("page 1 header not restored")
			}
			if !bytes.Equal(got[16:4016], pages[0][16:4016]) {
				t.Fatal("page 1 body mismatch")
			}
			if !bytes.Equal(got[4096:4096+4016], pages[1][:4016]) {
				t.Fatal("page 2 body mismatch")
			}
		})
	}

	// 错误密钥必须失败
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "message_0.db")
	if err := os.WriteFile(dbPath, rawData, 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	wrong := hex.EncodeToString(bytes.Repeat([]byte{0x7e}, common.KeySize))
	if err := decryptor.Decrypt(context.Background(), dbPath, wrong, &out); err == nil {
		t.Fatal("wrong key should fail decrypt")
	}
}
