package errors

import "net/http"

var (
	ErrAlreadyDecrypted              = New(nil, http.StatusBadRequest, "database file is already decrypted")
	ErrDecryptHashVerificationFailed = New(nil, http.StatusBadRequest, "hash verification failed during decryption")
	ErrDecryptIncorrectKey           = New(nil, http.StatusBadRequest, "incorrect decryption key")
	ErrDecryptOperationCanceled      = New(nil, http.StatusBadRequest, "decryption operation was canceled")
	ErrNoMemoryRegionsFound          = New(nil, http.StatusBadRequest, "no memory regions found")
	ErrReadMemoryTimeout             = New(nil, http.StatusInternalServerError, "read memory timeout")
	ErrWeChatOffline                 = New(nil, http.StatusBadRequest, "WeChat is offline")
	ErrSIPEnabled                    = New(nil, http.StatusBadRequest, "SIP is enabled")
	ErrValidatorNotSet               = New(nil, http.StatusBadRequest, "validator not set")
	ErrNoValidKey                    = New(nil, http.StatusBadRequest, "no valid key found")
	ErrWeChatDLLNotFound             = New(nil, http.StatusBadRequest, "WeChatWin.dll module not found")
)

func PlatformUnsupported(platform string, version int) *Error {
	return Newf(nil, http.StatusBadRequest, "unsupported platform: %s v%d", platform, version).WithStack()
}

func EncryptedDBFileNotFound(dataDir string) *Error {
	return Newf(nil, http.StatusBadRequest, "no encrypted WeChat database found under %s", dataDir).WithStack()
}

// WeChatKeyUnavailable 微信 4.0.3.39 起不再把数据密钥长期保留在内存中，
// 自动提取会失败，这里给出可操作的替代方案。
func WeChatKeyUnavailable(fullVersion string) *Error {
	return Newf(nil, http.StatusBadRequest,
		"微信 %s 已超过自动提取支持的版本（Windows 4.0.3.36 / macOS 4.0.3.80）："+
			"新版本不再长期在内存中保留数据密钥。"+
			"请用 wx_key / wcdb-key-tool 等工具提取密钥后，在「设置数据密钥」中手动填入"+
			"（多个库的密钥可用逗号分隔），或临时降级到支持的版本获取一次密钥", fullVersion).WithStack()
}

func DecryptCreateCipherFailed(cause error) *Error {
	return New(cause, http.StatusInternalServerError, "failed to create cipher").WithStack()
}

func DecodeKeyFailed(cause error) *Error {
	return New(cause, http.StatusBadRequest, "failed to decode hex key").WithStack()
}

func CreatePipeFileFailed(cause error) *Error {
	return New(cause, http.StatusInternalServerError, "failed to create pipe file").WithStack()
}

func OpenPipeFileFailed(cause error) *Error {
	return New(cause, http.StatusInternalServerError, "failed to open pipe file").WithStack()
}

func ReadPipeFileFailed(cause error) *Error {
	return New(cause, http.StatusInternalServerError, "failed to read from pipe file").WithStack()
}

func RunCmdFailed(cause error) *Error {
	return New(cause, http.StatusInternalServerError, "failed to run command").WithStack()
}

func ReadMemoryFailed(cause error) *Error {
	return New(cause, http.StatusInternalServerError, "failed to read memory").WithStack()
}

func OpenProcessFailed(cause error) *Error {
	return New(cause, http.StatusInternalServerError, "failed to open process").WithStack()
}

func WeChatAccountNotFound(name string) *Error {
	return Newf(nil, http.StatusBadRequest, "WeChat account not found: %s", name).WithStack()
}

func WeChatAccountNotOnline(name string) *Error {
	return Newf(nil, http.StatusBadRequest, "WeChat account is not online: %s", name).WithStack()
}

func RefreshProcessStatusFailed(cause error) *Error {
	return New(cause, http.StatusInternalServerError, "failed to refresh process status").WithStack()
}
