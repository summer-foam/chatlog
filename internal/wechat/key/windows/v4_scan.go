package windows

import (
	"bytes"
	"encoding/hex"
	"regexp"
	"strings"
)

// ConfigCipherNeedle 是 WCDB 配置里的类型名。
//
// 微信 4.1 之后不再把数据密钥以明文 32 字节数组的形式留在内存中，但表示
// “当前数据库使用哪个 Cipher 配置”的结构体仍然存在。通过定位这个类型名，
// 可以顺着对象引用找到经过简单 XOR 混淆的配置字符串（形如 x'<key><salt>'），
// 再配合 HMAC 校验拿到各数据库的密钥。
//
// 该思路来自 Windows 4.1+ 已验证可行的运行时只读扫描方案。
const ConfigCipherNeedle = "com.Tencent.WCDB.Config.Cipher"

// configCipherMask 是配置字符串在内存中使用的固定 XOR 掩码。
var configCipherMask = []byte{
	0xd2, 0xc7, 0x44, 0x24, 0x58, 0x02, 0x00, 0x00,
	0x00, 0x48, 0x89, 0x44, 0x24, 0x50, 0x48, 0x8b,
	0x45, 0x00, 0x48, 0x84, 0x4c, 0x24, 0x48, 0x48,
	0x89, 0x44, 0x25, 0x40, 0x48, 0x58, 0x4c, 0x24,
}

// v4KeyMemoryCutoff 微信从 4.0.3.39 开始不再把数据密钥长期留在内存中。
var v4KeyMemoryCutoff = [4]int{4, 0, 3, 39}

// keyMemoryCutoffReached 判断当前微信版本是否已经超过“密钥常驻内存”的支持范围。
// 无法解析版本时返回 false，按旧版本流程处理（会依次尝试所有扫描阶段）。
func keyMemoryCutoffReached(fullVersion string) bool {
	version, ok := parseV4Version(fullVersion)
	if !ok {
		return false
	}
	for i := range v4KeyMemoryCutoff {
		if version[i] != v4KeyMemoryCutoff[i] {
			return version[i] > v4KeyMemoryCutoff[i]
		}
	}
	return true
}

func parseV4Version(fullVersion string) ([4]int, bool) {
	var result [4]int
	parts := strings.Split(strings.TrimSpace(fullVersion), ".")
	count := 0
	for i := 0; i < len(parts) && i < len(result); i++ {
		part := strings.TrimSpace(parts[i])
		value := 0
		digits := 0
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				break
			}
			value = value*10 + int(part[j]-'0')
			digits++
		}
		if digits == 0 {
			break
		}
		result[i] = value
		count++
	}
	return result, count > 0
}

// KeyCandidate 是从内存中解析出的一个密钥候选。
type KeyCandidate struct {
	KeyHex  string // 64 位十六进制，32 字节
	SaltHex string // 可选，32 位十六进制，16 字节
	ImgHex  string // 可选，32 位十六进制，16 字节图片密钥
}

var configCipherLiteralRE = regexp.MustCompile(`[xX]'([0-9a-fA-F]{32,192})'`)

// ParseHexLiterals 扫描内存中的 SQLCipher 字面量：x'<hex>'。
// 支持 x'<64 hex>'、x'<64 hex key><32 hex salt>' 以及更长、按 32 位十六进制
// 步进的情况（微信不同版本会把多个密钥拼在一起）。
func ParseHexLiterals(data []byte) []KeyCandidate {
	candidates := make([]KeyCandidate, 0, 8)
	seen := make(map[string]struct{}, 8)

	for index := 0; index+2 < len(data); index++ {
		if data[index] != 'x' && data[index] != 'X' {
			continue
		}
		if data[index+1] != '\'' {
			continue
		}

		start := index + 2
		end := start
		for end < len(data) && end-start <= 200 && isHexByte(data[end]) {
			end++
		}
		if end >= len(data) || data[end] != '\'' || end == start {
			continue
		}

		for _, candidate := range hexRunToCandidates(string(data[start:end])) {
			key := candidate.KeyHex + "|" + candidate.SaltHex + "|" + candidate.ImgHex
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			candidates = append(candidates, candidate)
		}
		index = end
	}

	return candidates
}

// DecodeConfigCipherBlob 解码运行时 Config.Cipher 配置块。
func DecodeConfigCipherBlob(blob []byte) []KeyCandidate {
	if len(blob) == 0 || len(blob) > 1024 {
		return nil
	}

	decoded := xorRepeat(blob, configCipherMask)
	candidates := make([]KeyCandidate, 0, 4)
	seen := make(map[string]struct{}, 4)
	for _, match := range configCipherLiteralRE.FindAllSubmatch(decoded, -1) {
		for _, candidate := range hexRunToCandidates(string(match[1])) {
			key := candidate.KeyHex + "|" + candidate.SaltHex + "|" + candidate.ImgHex
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			candidates = append(candidates, candidate)
		}
	}
	return candidates
}

// hexRunToCandidates 把一段十六进制字符串切成可能的密钥与 salt。
func hexRunToCandidates(run string) []KeyCandidate {
	run = strings.ToLower(run)
	if len(run)%2 != 0 {
		return nil
	}
	if _, err := hex.DecodeString(run); err != nil {
		return nil
	}

	candidates := make([]KeyCandidate, 0, 2)
	add := func(keyHex, saltHex string) {
		if len(keyHex) != 64 || !isHexString(keyHex) {
			return
		}
		if saltHex != "" && (len(saltHex) != 32 || !isHexString(saltHex)) {
			saltHex = ""
		}
		candidates = append(candidates, KeyCandidate{KeyHex: keyHex, SaltHex: saltHex})
	}

	switch {
	case len(run) == 64:
		add(run, "")
	case len(run) == 32:
		// 16 字节更适合作为图片 AES 密钥候选
		candidates = append(candidates, KeyCandidate{ImgHex: run})
	case len(run) >= 96:
		// 优先按“64 hex key + 32 hex salt”解析
		add(run[:64], run[64:96])
		// 微信可能把多个密钥连续拼接，再按 32 位步进尝试
		if len(run) > 96 {
			for start := 32; start+64 <= len(run); start += 32 {
				if start == 0 {
					continue
				}
				salt := ""
				if start+96 <= len(run) {
					salt = run[start+64 : start+96]
				}
				add(run[start:start+64], salt)
			}
			add(run[len(run)-64:], "")
		}
	default:
		return nil
	}

	return candidates
}

func xorRepeat(data []byte, mask []byte) []byte {
	if len(mask) == 0 {
		return data
	}
	result := make([]byte, len(data))
	for i := range data {
		result[i] = data[i] ^ mask[i%len(mask)]
	}
	return result
}

// probableKeyBytes 过滤明显不是密钥的内存片段，减少昂贵的 PBKDF2 校验次数。
func probableKeyBytes(data []byte) bool {
	if len(data) != 32 {
		return false
	}

	allZero := true
	allFF := true
	distinct := make(map[byte]struct{}, 32)
	for _, b := range data {
		if b != 0 {
			allZero = false
		}
		if b != 0xFF {
			allFF = false
		}
		distinct[b] = struct{}{}
	}

	return !allZero && !allFF && len(distinct) >= 12
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHexByte(s[i]) {
			return false
		}
	}
	return true
}

// bytesIndexAll 返回 needle 在 data 中的所有位置，供定位类型名/对象引用使用。
func bytesIndexAll(data, needle []byte, limit int) []int {
	if len(needle) == 0 || len(data) < len(needle) {
		return nil
	}
	positions := make([]int, 0, 4)
	for offset := 0; ; {
		pos := bytes.Index(data[offset:], needle)
		if pos < 0 {
			break
		}
		positions = append(positions, offset+pos)
		if limit > 0 && len(positions) >= limit {
			break
		}
		offset += pos + 1
	}
	return positions
}
