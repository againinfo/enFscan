package lib

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"io"

	uuid "github.com/satori/go.uuid"
)

var (
	// CheckContent base64Shiro
	CheckContent = "rO0ABXNyADJvcmcuYXBhY2hlLnNoaXJvLnN1YmplY3QuU2ltcGxlUHJpbmNpcGFsQ29sbGVjdGlvbqh/WCXGowhKAwABTAAPcmVhbG1QcmluY2lwYWxzdAAPTGphdmEvdXRpbC9NYXA7eHBwdwEAeA=="
	// Content
	Content, _ = base64.StdEncoding.DecodeString(CheckContent)
)

// Padding PKCS7
func Padding(plainText []byte, blockSize int) []byte {
	//
	paddingLength := blockSize - len(plainText)%blockSize

	// paddingLengthpaddingLength
	paddingText := bytes.Repeat([]byte{byte(paddingLength)}, paddingLength)

	return append(plainText, paddingText...)
}

// GetShrioCookie Shiro Cookie
func GetShrioCookie(key, mode string) string {
	if mode == "gcm" {
		return AESGCMEncrypt(key)
	}
	return AESCBCEncrypt(key)
}

// AESCBCEncrypt AES-CBC
func AESCBCEncrypt(shirokey string) string {
	//
	key, err := base64.StdEncoding.DecodeString(shirokey)
	if err != nil {
		return ""
	}

	// AES
	block, err := aes.NewCipher(key)
	if err != nil {
		return ""
	}

	// PKCS7
	paddedContent := Padding(Content, block.BlockSize())

	// IV
	iv := uuid.NewV4().Bytes()

	// CBC
	blockMode := cipher.NewCBCEncrypter(block, iv)

	//
	cipherText := make([]byte, len(paddedContent))
	blockMode.CryptBlocks(cipherText, paddedContent)

	// IVbase64
	return base64.StdEncoding.EncodeToString(append(iv, cipherText...))
}

// AESGCMEncrypt AES-GCM(Shiro 1.4.2+)
func AESGCMEncrypt(shirokey string) string {
	//
	key, err := base64.StdEncoding.DecodeString(shirokey)
	if err != nil {
		return ""
	}

	// AES
	block, err := aes.NewCipher(key)
	if err != nil {
		return ""
	}

	// 16nonce
	nonce := make([]byte, 16)
	if _, readErr := io.ReadFull(rand.Reader, nonce); readErr != nil {
		return ""
	}

	// GCM
	aesgcm, err := cipher.NewGCMWithNonceSize(block, 16)
	if err != nil {
		return ""
	}

	//
	ciphertext := aesgcm.Seal(nil, nonce, Content, nil)

	// noncebase64
	return base64.StdEncoding.EncodeToString(append(nonce, ciphertext...))
}
