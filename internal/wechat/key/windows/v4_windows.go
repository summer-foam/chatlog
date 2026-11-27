package windows

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/windows"

	"github.com/sjzar/chatlog/internal/errors"
	"github.com/sjzar/chatlog/internal/wechat/decrypt"
	"github.com/sjzar/chatlog/internal/wechat/model"
)

const (
	MEM_PRIVATE = 0x20000

	// v4ChunkSize 一次读取的内存大小，避免把数百 MB 的区域整体读入内存
	v4ChunkSize = 4 * 1024 * 1024
	// v4Overlap 相邻 chunk 的重叠字节数，保证跨边界的特征/字面量不被漏掉
	v4Overlap = 256
	// v4SaltWindow 以数据库 salt 为锚点搜索密钥时，向两侧扩展的窗口大小
	v4SaltWindow = 0x400
	// v4MaxRegionSize 单个区域超过该大小时跳过，避免极端情况下的超长扫描
	v4MaxRegionSize = 2 * 1024 * 1024 * 1024
	// v4MaxRegions 最多扫描的区域数
	v4MaxRegions = 65536
)

var v4MaxUserAddress = uint64(0x7FFFFFFFFFFF)

type v4Region struct {
	base     uintptr
	size     uintptr
	writable bool
	private  bool
}

type v4KeySet struct {
	keys          []string
	seen          map[string]struct{}
	matched       map[string]struct{}
	attemptedRaw  map[string]struct{}
	attemptedPass map[string]struct{}
	attemptedSalt map[string]struct{}
	imgKey        string
	imgSeen       map[string]struct{}
	imgTarget     bool
	dbTargets     int
	passphrase    bool
}

func newV4KeySet(hasImgTarget bool, dbTargets int) *v4KeySet {
	return &v4KeySet{
		seen:          make(map[string]struct{}),
		matched:       make(map[string]struct{}),
		attemptedRaw:  make(map[string]struct{}),
		attemptedPass: make(map[string]struct{}),
		attemptedSalt: make(map[string]struct{}),
		imgSeen:       make(map[string]struct{}),
		imgTarget:     hasImgTarget,
		dbTargets:     dbTargets,
	}
}

func (s *v4KeySet) addDataKey(keyHex, rel, mode string) {
	if keyHex == "" {
		return
	}
	if _, ok := s.seen[keyHex]; !ok {
		s.seen[keyHex] = struct{}{}
		s.keys = append(s.keys, keyHex)
	}
	if rel != "" {
		s.matched[rel] = struct{}{}
	}
	if mode == decrypt.ModePassphrase {
		// passphrase 在同一账号的所有库中通用，命中一个即可覆盖全部库
		s.passphrase = true
	}
}

func (s *v4KeySet) addImgKey(keyHex string) {
	if keyHex == "" || s.imgKey != "" {
		return
	}
	if _, ok := s.imgSeen[keyHex]; ok {
		return
	}
	s.imgSeen[keyHex] = struct{}{}
	s.imgKey = keyHex
}

func (s *v4KeySet) hasDataKey() bool {
	return len(s.keys) > 0
}

func (s *v4KeySet) hasAllKeys() bool {
	if !s.hasDataKey() {
		return false
	}
	if s.imgTarget && s.imgKey == "" {
		return false
	}
	if s.passphrase {
		return true
	}
	// 4.1+ 每个库可能各有一把原始密钥，只有覆盖了所有已加载的目标库才算完成
	if s.dbTargets <= 0 {
		return true
	}
	return len(s.matched) >= s.dbTargets
}

// v4Budget 限制单个扫描阶段的校验次数，避免在新版本上把时间都花在 PBKDF2 上。
type v4Budget struct {
	attempts      int
	passphrase    int
	maxAttempts   int
	maxPassphrase int
}

func newV4Budget(maxAttempts, maxPassphrase int) *v4Budget {
	return &v4Budget{maxAttempts: maxAttempts, maxPassphrase: maxPassphrase}
}

func (b *v4Budget) allowAttempt() bool {
	if b.attempts >= b.maxAttempts {
		return false
	}
	b.attempts++
	return true
}

func (b *v4Budget) allowPassphrase() bool {
	if b.passphrase >= b.maxPassphrase {
		return false
	}
	b.passphrase++
	return true
}

func (e *V4Extractor) Extract(ctx context.Context, proc *model.Process) (string, string, error) {
	if proc.Status == model.StatusOffline {
		return "", "", errors.ErrWeChatOffline
	}
	if e.validator == nil {
		return "", "", errors.ErrValidatorNotSet
	}

	handle, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_QUERY_INFORMATION, false, proc.PID)
	if err != nil {
		return "", "", errors.OpenProcessFailed(err)
	}
	defer windows.CloseHandle(handle)

	regions := listReadableRegions(handle)
	if len(regions) == 0 {
		return "", "", errors.ErrNoMemoryRegionsFound
	}
	log.Debug().Msgf("V4 key scanner: %d readable regions", len(regions))

	found := newV4KeySet(e.validator.HasImgKeyTarget(), len(e.validator.Targets()))

	if keyMemoryCutoffReached(proc.FullVersion) {
		// 微信 4.0.3.39+：密钥不再以明文数组常驻内存。
		// 先按数据库 salt 锚定 SQLCipher 上下文中的派生密钥，这是最不依赖
		// 微信内部结构的一条路；再依次尝试 Config.Cipher、hex 字面量和旧结构。
		e.scanSaltAnchored(ctx, handle, regions, found, newV4Budget(65536, 0))
		if found.hasAllKeys() {
			return joinDataKeys(found), found.imgKey, nil
		}
		e.scanConfigCipher(ctx, handle, regions, found, newV4Budget(4096, 128))
		if found.hasAllKeys() {
			return joinDataKeys(found), found.imgKey, nil
		}
		e.scanHexLiterals(ctx, handle, regions, found, newV4Budget(4096, 128))
		if found.hasAllKeys() {
			return joinDataKeys(found), found.imgKey, nil
		}
		if !found.hasDataKey() {
			e.scanLegacyPattern(ctx, handle, regions, found, newV4Budget(16384, 2048))
		}
	} else {
		// 旧版本：结构特征命中率最高、速度最快，优先使用
		e.scanLegacyPattern(ctx, handle, regions, found, newV4Budget(16384, 4096))
		if found.hasAllKeys() {
			return joinDataKeys(found), found.imgKey, nil
		}
		e.scanSaltAnchored(ctx, handle, regions, found, newV4Budget(65536, 0))
		if found.hasAllKeys() {
			return joinDataKeys(found), found.imgKey, nil
		}
		e.scanHexLiterals(ctx, handle, regions, found, newV4Budget(4096, 128))
		if found.hasAllKeys() {
			return joinDataKeys(found), found.imgKey, nil
		}
		if !found.hasDataKey() {
			e.scanConfigCipher(ctx, handle, regions, found, newV4Budget(4096, 128))
		}
	}

	if !found.hasDataKey() {
		return "", "", errors.ErrNoValidKey
	}

	log.Debug().Msgf("V4 key scanner: found %d data key(s), image key: %v", len(found.keys), found.imgKey != "")
	return joinDataKeys(found), found.imgKey, nil
}

func joinDataKeys(found *v4KeySet) string {
	return strings.Join(found.keys, ",")
}

// privateRegions 只保留私有内存（堆、栈、匿名映射）。
// 密钥、std::string、配置对象都在私有内存中；跳过 DLL 镜像可以显著减少扫描量。
func privateRegions(regions []v4Region) []v4Region {
	filtered := make([]v4Region, 0, len(regions))
	for _, region := range regions {
		if region.private {
			filtered = append(filtered, region)
		}
	}
	return filtered
}

func listReadableRegions(handle windows.Handle) []v4Region {
	regions := make([]v4Region, 0, 256)

	address := uintptr(0x10000)
	maxAddress := uintptr(v4MaxUserAddress)
	if runtime.GOARCH == "386" {
		maxAddress = uintptr(0x7FFFFFFF)
	}

	for address < maxAddress && len(regions) < v4MaxRegions {
		var memInfo windows.MemoryBasicInformation
		err := windows.VirtualQueryEx(handle, address, &memInfo, unsafe.Sizeof(memInfo))
		if err != nil {
			break
		}

		regionSize := uintptr(memInfo.RegionSize)
		if regionSize == 0 {
			break
		}
		nextAddress := uintptr(memInfo.BaseAddress) + regionSize
		if nextAddress <= address {
			break
		}

		if isReadableRegion(&memInfo) && regionSize >= 4096 && regionSize <= v4MaxRegionSize {
			regions = append(regions, v4Region{
				base:     uintptr(memInfo.BaseAddress),
				size:     regionSize,
				writable: isWritableProtect(memInfo.Protect),
				private:  memInfo.Type == MEM_PRIVATE,
			})
		}

		address = nextAddress
	}

	return regions
}

func isReadableRegion(memInfo *windows.MemoryBasicInformation) bool {
	if memInfo.State != windows.MEM_COMMIT {
		return false
	}
	if memInfo.Protect&windows.PAGE_NOACCESS != 0 || memInfo.Protect&windows.PAGE_GUARD != 0 {
		return false
	}

	const readable = windows.PAGE_READONLY |
		windows.PAGE_READWRITE |
		windows.PAGE_WRITECOPY |
		windows.PAGE_EXECUTE_READ |
		windows.PAGE_EXECUTE_READWRITE |
		windows.PAGE_EXECUTE_WRITECOPY

	return memInfo.Protect&readable != 0
}

func isWritableProtect(protect uint32) bool {
	const writable = windows.PAGE_READWRITE |
		windows.PAGE_WRITECOPY |
		windows.PAGE_EXECUTE_READWRITE |
		windows.PAGE_EXECUTE_WRITECOPY
	return protect&writable != 0
}

func readProcessMemory(handle windows.Handle, address uintptr, size int) ([]byte, error) {
	if size <= 0 {
		return nil, fmt.Errorf("invalid read size: %d", size)
	}
	buffer := make([]byte, size)
	var read uintptr
	if err := windows.ReadProcessMemory(handle, address, &buffer[0], uintptr(size), &read); err != nil {
		return nil, err
	}
	if read == 0 {
		return nil, fmt.Errorf("read 0 bytes at 0x%X", address)
	}
	if int(read) > size {
		read = uintptr(size)
	}
	return buffer[:read], nil
}

// forEachMemoryChunk 按 chunk 分块遍历内存区域，并保留 overlap 字节的边界重叠。
func forEachMemoryChunk(ctx context.Context, handle windows.Handle, regions []v4Region, overlap int, fn func(base uintptr, data []byte) bool) bool {
	for _, region := range regions {
		select {
		case <-ctx.Done():
			return false
		default:
		}

		var tail []byte
		var tailBase uintptr

		for offset := uintptr(0); offset < region.size; {
			size := uintptr(v4ChunkSize)
			if region.size-offset < size {
				size = region.size - offset
			}

			chunk, err := readProcessMemory(handle, region.base+offset, int(size))
			if err != nil || len(chunk) == 0 {
				// 大块读取失败（常见于 PAGE_GUARD/并发释放）时降级为小块重试，
				// 避免因为一页不可读丢掉整个 4MB。
				if !readSubChunks(ctx, handle, region.base+offset, size, fn) {
					return false
				}
				tail = nil
				offset += size
				continue
			}

			data := chunk
			base := region.base + offset
			if len(tail) > 0 {
				data = append(tail, chunk...)
				base = tailBase
			}

			if !fn(base, data) {
				return false
			}

			if len(chunk) < int(size) {
				// 短读：下一次从实际读到的位置继续，不能按请求大小跳跃，
				// 否则 tailBase 与下一块之间会出现地址空洞。
				tail = nil
				offset += uintptr(len(chunk))
				continue
			}

			if overlap > 0 && len(data) > overlap {
				tail = append([]byte(nil), data[len(data)-overlap:]...)
				tailBase = base + uintptr(len(data)-overlap)
			} else {
				tail = nil
			}

			offset += size
		}
	}
	return true
}

func readSubChunks(ctx context.Context, handle windows.Handle, base uintptr, size uintptr, fn func(base uintptr, data []byte) bool) bool {
	const subChunk = 64 * 1024
	for offset := uintptr(0); offset < size; offset += subChunk {
		select {
		case <-ctx.Done():
			return false
		default:
		}

		current := uintptr(subChunk)
		if size-offset < current {
			current = size - offset
		}
		data, err := readProcessMemory(handle, base+offset, int(current))
		if err != nil || len(data) == 0 {
			continue
		}
		if !fn(base+offset, data) {
			return false
		}
	}
	return true
}

// scanLegacyPattern 保留原有结构特征扫描：内存中形如
// [ptr][0][0x20][0x2F] 的结构，ptr 指向 32 字节密钥。
func (e *V4Extractor) scanLegacyPattern(ctx context.Context, handle windows.Handle, regions []v4Region, found *v4KeySet, budget *v4Budget) {
	keyPattern := []byte{
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x2F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	ptrSize := 8
	seenAddr := make(map[uint64]struct{}, 256)

	forEachMemoryChunk(ctx, handle, privateRegions(regions), len(keyPattern)+ptrSize, func(_ uintptr, data []byte) bool {
		index := len(data)
		for {
			select {
			case <-ctx.Done():
				return false
			default:
			}

			index = bytes.LastIndex(data[:index], keyPattern)
			if index < ptrSize {
				break
			}

			ptrValue := binary.LittleEndian.Uint64(data[index-ptrSize : index])
			if ptrValue > 0x10000 && ptrValue < v4MaxUserAddress {
				if _, ok := seenAddr[ptrValue]; !ok {
					seenAddr[ptrValue] = struct{}{}
					if candidate, err := readProcessMemory(handle, uintptr(ptrValue), 32); err == nil && len(candidate) == 32 {
						e.considerCandidate(found, budget, candidate)
					}
				}
			}
			index--
		}
		return true
	})
}

func (e *V4Extractor) scanHexLiterals(ctx context.Context, handle windows.Handle, regions []v4Region, found *v4KeySet, budget *v4Budget) {
	forEachMemoryChunk(ctx, handle, privateRegions(regions), v4Overlap, func(_ uintptr, data []byte) bool {
		for _, candidate := range ParseHexLiterals(data) {
			e.considerHexCandidate(found, budget, candidate)
		}
		return true
	})
}

// scanSaltAnchored 以各数据库首页的 16 字节 salt 为锚点，在私有可写堆内存中
// 搜索附近的 32 字节原始密钥或指向密钥的指针。
//
// SQLCipher 为了解密页面，必须在连接上下文中保留派生后的加密密钥；用 salt
// 定点校验可以把搜索范围从整个进程缩小到极少几个位置，而且不依赖微信自己的
// C++ 对象布局，对 4.1/4.2 小版本变化的适应性更好。
func (e *V4Extractor) scanSaltAnchored(ctx context.Context, handle windows.Handle, regions []v4Region, found *v4KeySet, budget *v4Budget) {
	targets := e.validator.Targets()
	if len(targets) == 0 {
		return
	}

	type saltTarget struct {
		salt []byte
		hex  string
	}
	salts := make([]saltTarget, 0, len(targets))
	for _, target := range targets {
		salt, err := hex.DecodeString(target.Salt)
		if err != nil || len(salt) == 0 {
			continue
		}
		salts = append(salts, saltTarget{salt: salt, hex: target.Salt})
	}
	if len(salts) == 0 {
		return
	}

	privateRegions := make([]v4Region, 0, len(regions))
	for _, region := range regions {
		if region.private && region.writable {
			privateRegions = append(privateRegions, region)
		}
	}
	if len(privateRegions) == 0 {
		return
	}

	seenPtr := make(map[string]struct{}, 256)

	forEachMemoryChunk(ctx, handle, privateRegions, v4SaltWindow*2+32, func(base uintptr, data []byte) bool {
		for _, target := range salts {
			for _, pos := range bytesIndexAll(data, target.salt, 64) {
				if budget.attempts >= budget.maxAttempts {
					return false
				}

				start := pos - v4SaltWindow
				if start < 0 {
					start = 0
				}
				// 以绝对地址对齐到 8 字节边界；salt 自身未必 8 字节对齐，
				// 否则 64 位指针和 32 字节密钥都会整体错位扫不到。
				aligned := (uint64(base) + uint64(start)) &^ 7
				start = int(aligned - uint64(base))
				if start < 0 {
					start = 0
				}

				end := pos + v4SaltWindow
				if end > len(data) {
					end = len(data)
				}

				// 1) salt 附近的 32 字节窗口
				for offset := start; offset+32 <= end; offset += 8 {
					candidate := data[offset : offset+32]
					if !probableKeyBytes(candidate) {
						continue
					}
					e.considerCandidateForSalt(found, budget, candidate, target.hex)
				}

				// 2) salt 附近指向密钥的指针
				for offset := start; offset+8 <= end; offset += 8 {
					if len(seenPtr) >= 8192 {
						break
					}
					ptrValue := binary.LittleEndian.Uint64(data[offset : offset+8])
					if ptrValue <= 0x10000 || ptrValue >= v4MaxUserAddress {
						continue
					}
					ptrKey := fmt.Sprintf("%s:%x", target.hex, ptrValue)
					if _, ok := seenPtr[ptrKey]; ok {
						continue
					}
					seenPtr[ptrKey] = struct{}{}
					if candidate, err := readProcessMemory(handle, uintptr(ptrValue), 32); err == nil && len(candidate) == 32 {
						e.considerCandidateForSalt(found, budget, candidate, target.hex)
					}
				}
			}
		}
		return true
	})
}

func (e *V4Extractor) scanConfigCipher(ctx context.Context, handle windows.Handle, regions []v4Region, found *v4KeySet, budget *v4Budget) {
	needle := []byte(ConfigCipherNeedle)

	// 第一步：定位类型名字符串
	needleAddresses := make(map[uint64]struct{}, 8)
	forEachMemoryChunk(ctx, handle, regions, len(needle), func(base uintptr, data []byte) bool {
		for _, pos := range bytesIndexAll(data, needle, 64) {
			needleAddresses[uint64(base)+uint64(pos)] = struct{}{}
			if len(needleAddresses) >= 256 {
				return false
			}
		}
		return true
	})
	if len(needleAddresses) == 0 {
		log.Debug().Msg("V4 Config.Cipher scan: needle not found in memory")
		return
	}
	log.Debug().Msgf("V4 Config.Cipher scan: %d needle address(es)", len(needleAddresses))

	// 第二步：构造 [string_ptr][string_len] 引用模式
	patterns := make([][]byte, 0, len(needleAddresses))
	for address := range needleAddresses {
		pattern := make([]byte, 16)
		binary.LittleEndian.PutUint64(pattern[0:8], address)
		binary.LittleEndian.PutUint64(pattern[8:16], uint64(len(needle)))
		patterns = append(patterns, pattern)
	}

	seenConfig := make(map[uint64]struct{}, 32)
	configOffsets := []uint64{0x88, 0x80, 0x90, 0x78, 0x98, 0xA0}

	forEachMemoryChunk(ctx, handle, regions, 0x100, func(base uintptr, data []byte) bool {
		for _, pattern := range patterns {
			select {
			case <-ctx.Done():
				return false
			default:
			}

			for _, pos := range bytesIndexAll(data, pattern, 1024) {
				qaddr := uint64(base) + uint64(pos)
				if qaddr < 0x10 {
					continue
				}

				node, err := readProcessMemory(handle, uintptr(qaddr-0x10), 0x50)
				if err != nil || len(node) < 0x40 {
					continue
				}

				nodeStringPtr := binary.LittleEndian.Uint64(node[0x10:0x18])
				nodeStringLen := binary.LittleEndian.Uint64(node[0x18:0x20])
				if _, ok := needleAddresses[nodeStringPtr]; !ok || nodeStringLen != uint64(len(needle)) {
					continue
				}

				// 不同微信小版本的 node 结构可能有偏移差异，逐个尝试；
				// 最终仍须通过数据库 HMAC 校验，试错不会引入错误密钥。
				for _, pointerOffset := range []uint64{0x28, 0x20, 0x30, 0x38} {
					configPtr := binary.LittleEndian.Uint64(node[pointerOffset : pointerOffset+8])
					if configPtr < 0x10000 || configPtr >= v4MaxUserAddress {
						continue
					}
					if _, ok := seenConfig[configPtr]; ok {
						continue
					}
					seenConfig[configPtr] = struct{}{}

					e.scanConfigObject(ctx, handle, configPtr, configOffsets, found, budget)
				}
			}
		}
		return true
	})
}

func (e *V4Extractor) scanConfigObject(ctx context.Context, handle windows.Handle, configPtr uint64, offsets []uint64, found *v4KeySet, budget *v4Budget) {
	for _, offset := range offsets {
		select {
		case <-ctx.Done():
			return
		default:
		}

		obj, err := readProcessMemory(handle, uintptr(configPtr+offset), 0x28)
		if err != nil || len(obj) < 0x18 {
			continue
		}

		dataPtr := binary.LittleEndian.Uint64(obj[0x08:0x10])
		dataLen := binary.LittleEndian.Uint64(obj[0x10:0x18])
		if dataLen == 0 || dataLen > 1024 || dataPtr < 0x10000 || dataPtr >= v4MaxUserAddress {
			continue
		}

		blob, err := readProcessMemory(handle, uintptr(dataPtr), int(dataLen))
		if err != nil || len(blob) != int(dataLen) {
			continue
		}

		for _, candidate := range DecodeConfigCipherBlob(blob) {
			e.considerHexCandidate(found, budget, candidate)
		}
	}
}

func (e *V4Extractor) considerHexCandidate(found *v4KeySet, budget *v4Budget, candidate KeyCandidate) {
	if candidate.KeyHex != "" && budget.attempts < budget.maxAttempts {
		if key, err := hex.DecodeString(candidate.KeyHex); err == nil && len(key) == 32 {
			if candidate.SaltHex != "" {
				if e.validator.HasSalt(candidate.SaltHex) {
					e.considerCandidateForSalt(found, budget, key, candidate.SaltHex)
				} else {
					// 内嵌 salt 不属于当前账号（可能是拼接误切），按普通候选处理
					e.considerCandidate(found, budget, key)
				}
			} else {
				e.considerCandidate(found, budget, key)
			}
		}
	}

	if candidate.ImgHex != "" {
		if key, err := hex.DecodeString(candidate.ImgHex); err == nil && len(key) >= 16 {
			e.considerImgCandidate(found, key)
		}
	}
}

// considerCandidate 校验一个 32 字节密钥候选；只有通过某个数据库的 HMAC
// 校验才会被采纳，因此不会把普通内存数据误判为密钥。
func (e *V4Extractor) considerCandidate(found *v4KeySet, budget *v4Budget, candidate []byte) {
	if len(candidate) != 32 || !probableKeyBytes(candidate) {
		return
	}

	keyHex := hex.EncodeToString(candidate)
	if _, ok := found.seen[keyHex]; ok {
		return
	}

	// raw 与 passphrase 分开记录“已尝试”，避免某个阶段 passphrase 预算为 0
	// 时把候选永久拉黑，导致后续阶段漏掉真正的 passphrase。
	needRaw := false
	if _, ok := found.attemptedRaw[keyHex]; !ok {
		needRaw = budget.allowAttempt()
		if needRaw {
			found.attemptedRaw[keyHex] = struct{}{}
		}
	}
	needPass := false
	if _, ok := found.attemptedPass[keyHex]; !ok {
		needPass = true
	}

	if needRaw {
		if rel, ok := e.validator.ValidateRawAny(candidate); ok {
			found.addDataKey(keyHex, rel, decrypt.ModeRaw)
			e.considerImgCandidate(found, candidate)
			return
		}
	}

	if needPass && budget.allowPassphrase() {
		found.attemptedPass[keyHex] = struct{}{}
		if rel, ok := e.validator.ValidatePassphrase(candidate); ok {
			found.addDataKey(keyHex, rel, decrypt.ModePassphrase)
		}
	}

	e.considerImgCandidate(found, candidate)
}

// considerCandidateForSalt 用候选自带的 salt 只校验对应的数据库。
func (e *V4Extractor) considerCandidateForSalt(found *v4KeySet, budget *v4Budget, candidate []byte, saltHex string) {
	if len(candidate) != 32 || !probableKeyBytes(candidate) {
		return
	}

	keyHex := hex.EncodeToString(candidate)
	if _, ok := found.seen[keyHex]; ok {
		return
	}

	// 按 (key, salt) 组合去重：同一段内存里检出的候选可能同时落在多个
	// salt 的窗口内，不能因为对库 A 校验失败就跳过库 B。
	rawAttemptKey := "r|" + keyHex + "|" + saltHex
	passAttemptKey := "p|" + keyHex + "|" + saltHex

	if _, ok := found.attemptedSalt[rawAttemptKey]; !ok && budget.allowAttempt() {
		found.attemptedSalt[rawAttemptKey] = struct{}{}
		if rel, ok := e.validator.ValidateRawForSalt(candidate, saltHex); ok {
			found.addDataKey(keyHex, rel, decrypt.ModeRaw)
			e.considerImgCandidate(found, candidate)
			return
		}
	}

	if _, ok := found.attemptedSalt[passAttemptKey]; !ok && budget.allowPassphrase() {
		found.attemptedSalt[passAttemptKey] = struct{}{}
		if rel, ok := e.validator.ValidatePassphraseForSalt(candidate, saltHex); ok {
			found.addDataKey(keyHex, rel, decrypt.ModePassphrase)
		}
	}

	e.considerImgCandidate(found, candidate)
}

func (e *V4Extractor) considerImgCandidate(found *v4KeySet, candidate []byte) {
	if found.imgKey != "" || len(candidate) < 16 || !found.imgTarget {
		return
	}
	keyHex := hex.EncodeToString(candidate[:16])
	if _, ok := found.imgSeen[keyHex]; ok {
		return
	}
	found.imgSeen[keyHex] = struct{}{}
	if e.validator.ValidateImgKey(candidate) {
		found.addImgKey(keyHex)
	}
}
