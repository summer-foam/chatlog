package wechat

import "strings"

// 微信从以下版本开始不再长期在内存中保留数据库数据密钥。
var keyMemoryCutoffs = map[string][4]int{
	"windows": {4, 0, 3, 39},
	"darwin":  {4, 0, 3, 81},
}

// keyMayNoLongerBeInMemory 判断版本是否已经超过"密钥常驻内存"的支持范围。
// 无法解析版本时返回 false，避免对未知版本给出误导性的提示。
func keyMayNoLongerBeInMemory(platform, fullVersion string) bool {
	cutoff, ok := keyMemoryCutoffs[platform]
	if !ok {
		return false
	}
	version, ok := parseVersion(fullVersion)
	if !ok {
		return false
	}
	for i := range cutoff {
		if version[i] != cutoff[i] {
			return version[i] > cutoff[i]
		}
	}
	return true
}

func parseVersion(fullVersion string) ([4]int, bool) {
	var result [4]int
	parts := strings.Split(strings.TrimSpace(fullVersion), ".")
	if len(parts) == 0 {
		return result, false
	}
	count := 0
	for i := 0; i < len(parts) && i < len(result); i++ {
		part := strings.TrimSpace(parts[i])
		value, ok := leadingNumber(part)
		if !ok {
			break
		}
		result[i] = value
		count++
	}
	return result, count > 0
}

// leadingNumber 解析版本号片段的前导数字，兼容 "39-beta" 这类后缀。
func leadingNumber(part string) (int, bool) {
	value := 0
	digits := 0
	for i := 0; i < len(part); i++ {
		if part[i] < '0' || part[i] > '9' {
			break
		}
		value = value*10 + int(part[i]-'0')
		digits++
	}
	return value, digits > 0
}
