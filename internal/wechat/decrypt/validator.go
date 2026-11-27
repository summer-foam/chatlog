package decrypt

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sjzar/chatlog/internal/errors"
	"github.com/sjzar/chatlog/internal/wechat/decrypt/common"
	"github.com/sjzar/chatlog/pkg/util/dat2img"
)

// 密钥类型
const (
	ModePassphrase = "passphrase" // PBKDF2 派生后使用
	ModeRaw        = "raw"        // SQLCipher 原始密钥，跳过 PBKDF2
)

const maxDBTargets = 256

// DBKeyTarget 一个可用于校验的数据库文件
type DBKeyTarget struct {
	Path  string
	Rel   string
	Salt  string
	Page1 []byte
}

type Validator struct {
	platform        string
	version         int
	decryptor       Decryptor
	targets         []DBKeyTarget
	saltIndex       map[string]int
	imgKeyValidator *dat2img.AesKeyValidator
}

// NewValidator 创建一个仅用于验证的验证器。
//
// 会扫描 dataDir 下所有数据库文件，而不是只依赖某一个固定文件：微信 4.0/4.1
// 的目录结构、数据库分片方式都在变化，按目录整体加载更稳妥，也让 4.1 之后
// “每个库一把密钥”的场景可以逐库校验。
func NewValidator(platform string, version int, dataDir string) (*Validator, error) {
	return NewValidatorWithFile(platform, version, dataDir)
}

func NewValidatorWithFile(platform string, version int, dataDir string) (*Validator, error) {
	decryptor, err := NewDecryptor(platform, version)
	if err != nil {
		return nil, err
	}

	targets, err := loadDBTargets(dataDir, decryptor.GetPageSize())
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, errors.EncryptedDBFileNotFound(dataDir)
	}

	validator := &Validator{
		platform:  platform,
		version:   version,
		decryptor: decryptor,
		targets:   targets,
		saltIndex: make(map[string]int, len(targets)),
	}
	for i := range targets {
		validator.saltIndex[targets[i].Salt] = i
	}

	if version == 4 {
		validator.imgKeyValidator = dat2img.NewImgKeyValidator(dataDir)
	}

	return validator, nil
}

// Targets 返回可用于校验的数据库文件列表
func (v *Validator) Targets() []DBKeyTarget {
	return v.targets
}

// HasSalt 判断给定 salt 是否属于账号下的某个数据库。
func (v *Validator) HasSalt(saltHex string) bool {
	_, ok := v.saltIndex[saltHex]
	return ok
}

// Validate 验证密钥是否有效（按 passphrase 处理）。
//
// 只校验主库：passphrase 在同一账号的所有库中通用，而 PBKDF2 很昂贵，
// 不能对每个候选密钥遍历全部数据库。
func (v *Validator) Validate(key []byte) bool {
	if len(v.targets) == 0 {
		return false
	}
	return v.decryptor.Validate(v.targets[0].Page1, key)
}

// ValidateRaw 验证密钥是否是原始加密密钥，只要任意一个数据库校验通过即有效。
// 原始密钥校验只需 2 轮 PBKDF2，遍历全部库的开销可以忽略。
func (v *Validator) ValidateRaw(key []byte) bool {
	_, ok := v.ValidateRawAny(key)
	return ok
}

// ValidateRawAny 验证密钥是否是原始加密密钥，返回命中的数据库。
func (v *Validator) ValidateRawAny(key []byte) (string, bool) {
	for _, target := range v.targets {
		if v.decryptor.ValidateRaw(target.Page1, key) {
			return target.Rel, true
		}
	}
	return "", false
}

// ValidatePassphrase 验证密钥是否是 passphrase，只校验主库。
func (v *Validator) ValidatePassphrase(key []byte) (string, bool) {
	if len(v.targets) == 0 {
		return "", false
	}
	target := v.targets[0]
	if v.decryptor.Validate(target.Page1, key) {
		return target.Rel, true
	}
	return "", false
}

// ValidateRawForSalt 用已知 salt 精确定位数据库并校验原始密钥。
func (v *Validator) ValidateRawForSalt(key []byte, saltHex string) (string, bool) {
	index, ok := v.saltIndex[saltHex]
	if !ok {
		return "", false
	}
	target := v.targets[index]
	if v.decryptor.ValidateRaw(target.Page1, key) {
		return target.Rel, true
	}
	return "", false
}

// ValidatePassphraseForSalt 用已知 salt 精确定位数据库并校验 passphrase。
func (v *Validator) ValidatePassphraseForSalt(key []byte, saltHex string) (string, bool) {
	index, ok := v.saltIndex[saltHex]
	if !ok {
		return "", false
	}
	target := v.targets[index]
	if v.decryptor.Validate(target.Page1, key) {
		return target.Rel, true
	}
	return "", false
}

// ValidateForSalt 用已知 salt 精确定位数据库，依次尝试原始密钥与 passphrase。
func (v *Validator) ValidateForSalt(key []byte, saltHex string) (string, string, bool) {
	if rel, ok := v.ValidateRawForSalt(key, saltHex); ok {
		return rel, ModeRaw, true
	}
	if rel, ok := v.ValidatePassphraseForSalt(key, saltHex); ok {
		return rel, ModePassphrase, true
	}
	return "", "", false
}

// ValidateAny 依次尝试 passphrase 与原始密钥两种模式。
// 返回命中的数据库、密钥模式以及是否有效。
func (v *Validator) ValidateAny(key []byte) (string, string, bool) {
	if rel, ok := v.ValidateRawAny(key); ok {
		return rel, ModeRaw, true
	}
	if rel, ok := v.ValidatePassphrase(key); ok {
		return rel, ModePassphrase, true
	}
	return "", "", false
}

// HasImgKeyTarget 是否有可用于校验图片密钥的样本。
func (v *Validator) HasImgKeyTarget() bool {
	return v.imgKeyValidator != nil
}

func (v *Validator) ValidateImgKey(key []byte) bool {
	if v.imgKeyValidator == nil {
		return false
	}
	return v.imgKeyValidator.Validate(key)
}

// dbPriority 让主消息库排在最前面，passphrase 校验只需要跑一次 PBKDF2
func dbPriority(rel string) int {
	rel = strings.ToLower(filepath.ToSlash(rel))
	switch {
	case strings.HasSuffix(rel, "message/message_0.db"),
		strings.HasSuffix(rel, "message/msg_0.db"),
		strings.HasSuffix(rel, "msg/misc.db"),
		strings.HasSuffix(rel, "msg/multi/msg0.db"):
		return 0
	case strings.HasSuffix(rel, "session/session.db"):
		return 1
	case strings.HasSuffix(rel, "contact/contact.db"):
		return 2
	case strings.HasPrefix(rel, "message/"), strings.HasPrefix(rel, "msg/"):
		return 3
	default:
		return 4
	}
}

// mediaDirNames 是可以安全跳过的媒体目录，避免在账号目录下遍历海量图片/视频。
var mediaDirNames = map[string]struct{}{
	"filestorage": {}, "filestoragev2": {}, "file": {}, "attach": {}, "msgattach": {},
	"video": {}, "videov2": {}, "image": {}, "audio": {}, "cache": {}, "webcache": {},
	"favorite": {}, "favorites": {}, "sns": {}, "emoticon": {}, "customemotion": {},
	"stickers": {}, "avatar": {}, "applet": {}, "temp": {}, "backup": {},
}

func loadDBTargets(dataDir string, pageSize int) ([]DBKeyTarget, error) {
	if dataDir == "" {
		return nil, nil
	}

	// 微信 4.x 的数据库集中在 db_storage 下，只遍历这个目录即可；
	// 3.x 没有该目录，退回到账号根目录，并跳过明显的媒体目录。
	root := dataDir
	if info, err := os.Stat(filepath.Join(dataDir, "db_storage")); err == nil && info.IsDir() {
		root = filepath.Join(dataDir, "db_storage")
	}
	// 调用方可能直接传入 db_storage：此时不能按媒体目录名裁剪，
	// 否则会误跳过 favorite.db / sns.db / emoticon.db 等真实数据库。
	pruneMedia := !strings.EqualFold(filepath.Base(filepath.Clean(root)), "db_storage")

	targets := make([]DBKeyTarget, 0, 32)
	walkErr := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if entry.IsDir() {
			// 全文索引目录不参与解密，跳过以节省时间
			if strings.EqualFold(entry.Name(), "fts") {
				return filepath.SkipDir
			}
			if pruneMedia {
				if _, ok := mediaDirNames[strings.ToLower(entry.Name())]; ok {
					return filepath.SkipDir
				}
			}
			return nil
		}
		name := strings.ToLower(entry.Name())
		if !strings.HasSuffix(name, ".db") || name == "thumbs.db" {
			return nil
		}
		if len(targets) >= maxDBTargets {
			return filepath.SkipAll
		}

		dbFile, err := common.OpenDBFile(path, pageSize)
		if err != nil {
			// 已解密的明文库、损坏文件等直接跳过
			return nil
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = entry.Name()
		}
		targets = append(targets, DBKeyTarget{
			Path:  path,
			Rel:   filepath.ToSlash(rel),
			Salt:  hex.EncodeToString(dbFile.Salt),
			Page1: dbFile.FirstPage,
		})
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	sort.SliceStable(targets, func(i, j int) bool {
		pi, pj := dbPriority(targets[i].Rel), dbPriority(targets[j].Rel)
		if pi != pj {
			return pi < pj
		}
		return targets[i].Rel < targets[j].Rel
	})

	return targets, nil
}
