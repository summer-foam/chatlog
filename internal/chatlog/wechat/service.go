package wechat

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/rs/zerolog/log"

	"github.com/sjzar/chatlog/internal/errors"
	"github.com/sjzar/chatlog/internal/wechat"
	"github.com/sjzar/chatlog/internal/wechat/decrypt"
	"github.com/sjzar/chatlog/pkg/filemonitor"
	"github.com/sjzar/chatlog/pkg/util"
)

var (
	DebounceTime = 1 * time.Second
	MaxWaitTime  = 10 * time.Second
)

type Service struct {
	conf           Config
	lastEvents     map[string]time.Time
	pendingActions map[string]bool
	mutex          sync.Mutex
	fileLocks      map[string]*sync.Mutex
	fm             *filemonitor.FileMonitor
}

type Config interface {
	GetDataKey() string
	GetDataDir() string
	GetWorkDir() string
	GetPlatform() string
	GetVersion() int
}

func NewService(conf Config) *Service {
	return &Service{
		conf:           conf,
		lastEvents:     make(map[string]time.Time),
		pendingActions: make(map[string]bool),
		fileLocks:      make(map[string]*sync.Mutex),
	}
}

// lockFile 让同一个数据库文件的解密串行执行（自动解密和启动时解密可能并发触发）。
func (s *Service) lockFile(path string) func() {
	s.mutex.Lock()
	lock, ok := s.fileLocks[path]
	if !ok {
		lock = &sync.Mutex{}
		s.fileLocks[path] = lock
	}
	s.mutex.Unlock()

	lock.Lock()
	return lock.Unlock
}

// GetWeChatInstances returns all running WeChat instances
func (s *Service) GetWeChatInstances() []*wechat.Account {
	wechat.Load()
	return wechat.GetAccounts()
}

// GetDataKey extracts the encryption key from a WeChat process
func (s *Service) GetDataKey(info *wechat.Account) (string, error) {
	if info == nil {
		return "", fmt.Errorf("no WeChat instance selected")
	}

	key, _, err := info.GetKey(context.Background())
	if err != nil {
		return "", err
	}

	return key, nil
}

func (s *Service) StartAutoDecrypt() error {
	log.Info().Msgf("start auto decrypt, data dir: %s", s.conf.GetDataDir())
	dbGroup, err := filemonitor.NewFileGroup("wechat", s.conf.GetDataDir(), `.*\.db$`, []string{"fts"})
	if err != nil {
		return err
	}
	dbGroup.AddCallback(s.DecryptFileCallback)

	s.fm = filemonitor.NewFileMonitor()
	s.fm.AddGroup(dbGroup)
	if err := s.fm.Start(); err != nil {
		log.Debug().Err(err).Msg("failed to start file monitor")
		return err
	}
	return nil
}

func (s *Service) StopAutoDecrypt() error {
	if s.fm != nil {
		if err := s.fm.Stop(); err != nil {
			return err
		}
	}
	s.fm = nil
	return nil
}

func (s *Service) DecryptFileCallback(event fsnotify.Event) error {
	// Local file system
	// WRITE         "/db_storage/message/message_0.db"
	// WRITE         "/db_storage/message/message_0.db"
	// WRITE|CHMOD   "/db_storage/message/message_0.db"
	// Syncthing
	// REMOVE        "/app/data/db_storage/session/session.db"
	// CREATE        "/app/data/db_storage/session/session.db" ← "/app/data/db_storage/session/.syncthing.session.db.tmp"
	// CHMOD         "/app/data/db_storage/session/session.db"
	if !(event.Op.Has(fsnotify.Write) || event.Op.Has(fsnotify.Create)) {
		return nil
	}

	s.mutex.Lock()
	s.lastEvents[event.Name] = time.Now()

	if !s.pendingActions[event.Name] {
		s.pendingActions[event.Name] = true
		s.mutex.Unlock()
		go s.waitAndProcess(event.Name)
	} else {
		s.mutex.Unlock()
	}

	return nil
}

func (s *Service) waitAndProcess(dbFile string) {
	start := time.Now()
	for {
		time.Sleep(DebounceTime)

		s.mutex.Lock()
		lastEventTime := s.lastEvents[dbFile]
		elapsed := time.Since(lastEventTime)
		totalElapsed := time.Since(start)

		if elapsed >= DebounceTime || totalElapsed >= MaxWaitTime {
			s.pendingActions[dbFile] = false
			s.mutex.Unlock()

			log.Debug().Msgf("Processing file: %s", dbFile)
			s.DecryptDBFile(dbFile)
			return
		}
		s.mutex.Unlock()
	}
}

func (s *Service) DecryptDBFile(dbFile string) (err error) {

	decryptor, err := decrypt.NewDecryptor(s.conf.GetPlatform(), s.conf.GetVersion())
	if err != nil {
		return err
	}

	keys := decrypt.SplitKeys(s.conf.GetDataKey())
	if len(keys) == 0 {
		return errors.ErrKeyEmpty
	}

	output := filepath.Join(s.conf.GetWorkDir(), dbFile[len(s.conf.GetDataDir()):])
	if err := util.PrepareDir(filepath.Dir(output)); err != nil {
		return err
	}

	// 同一文件串行处理，避免自动解密与启动时解密同时写临时文件
	unlock := s.lockFile(dbFile)
	defer unlock()

	outputFile, err := os.CreateTemp(filepath.Dir(output), filepath.Base(output)+".*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create output file: %v", err)
	}
	tempName := outputFile.Name()
	closed := false
	defer func() {
		if !closed {
			_ = outputFile.Close()
		}
		if err != nil {
			// 没有成功解密时不要留下空的 .db，否则后续服务会误以为库存在
			_ = os.Remove(tempName)
		}
	}()

	// 微信 4.1 之后同一个账号下不同数据库可能使用不同密钥，
	// 因此逐个尝试候选密钥，直到有一个能通过该库的 HMAC 校验。
	var lastErr error
	for _, key := range keys {
		if _, err := outputFile.Seek(0, 0); err != nil {
			return fmt.Errorf("failed to seek output file: %v", err)
		}
		if err := outputFile.Truncate(0); err != nil {
			return fmt.Errorf("failed to truncate output file: %v", err)
		}

		decryptErr := decryptor.Decrypt(context.Background(), dbFile, key, outputFile)
		if decryptErr == nil {
			lastErr = nil
			break
		}

		if errors.Is(decryptErr, errors.ErrAlreadyDecrypted) {
			input, openErr := os.Open(dbFile)
			if openErr != nil {
				return openErr
			}
			_, copyErr := io.Copy(outputFile, input)
			_ = input.Close()
			if copyErr != nil {
				return copyErr
			}
			lastErr = nil
			break
		}

		lastErr = decryptErr
		// 只有"密钥不对"才值得换下一把；文件/IO 错误应立即返回
		if !errors.Is(decryptErr, errors.ErrDecryptIncorrectKey) {
			break
		}
	}

	if lastErr != nil {
		log.Err(lastErr).Msgf("failed to decrypt %s with %d candidate key(s)", dbFile, len(keys))
		return lastErr
	}

	if err := outputFile.Close(); err != nil {
		return err
	}
	closed = true

	if err := os.Rename(tempName, output); err != nil {
		return fmt.Errorf("failed to rename %s to %s: %w", tempName, output, err)
	}

	log.Debug().Msgf("Decrypted %s to %s", dbFile, output)

	return nil
}

func (s *Service) DecryptDBFiles() error {
	dbGroup, err := filemonitor.NewFileGroup("wechat", s.conf.GetDataDir(), `.*\.db$`, []string{"fts"})
	if err != nil {
		return err
	}

	dbFiles, err := dbGroup.List()
	if err != nil {
		return err
	}

	for _, dbFile := range dbFiles {
		if err := s.DecryptDBFile(dbFile); err != nil {
			log.Debug().Msgf("DecryptDBFile %s failed: %v", dbFile, err)
			continue
		}
	}

	return nil
}
