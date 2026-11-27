package decrypt

import (
	"encoding/hex"
	"strings"
)

// SplitKeys 把配置中的密钥字符串拆分为多个候选密钥。
//
// 微信 4.1 之后每个数据库可能使用不同的派生密钥，自动提取或第三方工具可能一次
// 给出多把密钥，因此 data_key 允许使用逗号、分号、空白或换行分隔多把密钥。
// 同时兼容第三方工具的常见格式：
//   - 64 位十六进制：32 字节密钥
//   - 96 位十六进制：64 位 key + 32 位 salt，只取 key
//   - x'<hex>' / 0x<hex> 包裹
func SplitKeys(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		switch r {
		case ',', ';', ' ', '\t', '\r', '\n':
			return true
		}
		return false
	})

	keys := make([]string, 0, len(fields))
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		key := normalizeKey(field)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		keys = append(keys, key)
	}

	return keys
}

// normalizeKey 把各种输入格式归一化为 32 字节密钥的 64 位十六进制。
func normalizeKey(field string) string {
	field = strings.ToLower(strings.TrimSpace(field))
	field = strings.TrimPrefix(field, "0x")

	if len(field) >= 3 && field[0] == 'x' && field[1] == '\'' && strings.HasSuffix(field, "'") {
		field = field[2 : len(field)-1]
	}

	if !isHex(field) {
		return ""
	}

	switch len(field) {
	case 64:
		return field
	case 96:
		// x'<64 位 key><32 位 salt>'，密钥在前
		return field[:64]
	default:
		return ""
	}
}

func isHex(s string) bool {
	if len(s) == 0 {
		return false
	}
	if _, err := hex.DecodeString(s); err != nil {
		return false
	}
	return true
}

// JoinKeys 将多把密钥合并为可存入 data_key 的字符串。
func JoinKeys(keys []string) string {
	return strings.Join(keys, ",")
}
