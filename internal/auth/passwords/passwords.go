package passwords

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const MaxLength = 128
const (
	argon2idMemoryKiB   = 19 * 1024
	argon2idIterations  = 2
	argon2idParallelism = 1
	argon2idSaltLength  = 16
	argon2idKeyLength   = 32
)

func Hash(password string) (string, error) {
	if utf8.RuneCountInString(password) > MaxLength {
		return "", fmt.Errorf("password must not exceed %d characters", MaxLength)
	}
	salt := make([]byte, argon2idSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	derivedKey := argon2.IDKey([]byte(password), salt, argon2idIterations, argon2idMemoryKiB, argon2idParallelism, argon2idKeyLength)
	return encodeArgon2idHash(argon2idHash{
		version:     argon2.Version,
		memoryKiB:   argon2idMemoryKiB,
		iterations:  argon2idIterations,
		parallelism: argon2idParallelism,
		salt:        salt,
		derivedKey:  derivedKey,
	}), nil
}

func Verify(password, encodedHash string) bool {
	if utf8.RuneCountInString(password) > MaxLength {
		return false
	}
	if strings.HasPrefix(encodedHash, "$argon2id") {
		return verifyArgon2id(password, encodedHash)
	}
	expectedHash, ok := decodeLegacyHash(encodedHash)
	if !ok {
		return false
	}
	candidateHash := sha256.Sum256([]byte(password))
	return subtle.ConstantTimeCompare(candidateHash[:], expectedHash) == 1
}

func verifyArgon2id(password, encodedHash string) bool {
	storedHash, ok := parseArgon2idHash(encodedHash)
	if !ok || storedHash.version != argon2.Version || len(storedHash.derivedKey) == 0 {
		return false
	}
	candidateKey := argon2.IDKey(
		[]byte(password),
		storedHash.salt,
		storedHash.iterations,
		storedHash.memoryKiB,
		storedHash.parallelism,
		uint32(len(storedHash.derivedKey)),
	)
	return subtle.ConstantTimeCompare(candidateKey, storedHash.derivedKey) == 1
}

func NeedsRehash(encodedHash string) bool {
	if strings.HasPrefix(encodedHash, "$argon2id$") {
		storedHash, ok := parseArgon2idHash(encodedHash)
		if !ok {
			return false
		}
		return storedHash.version != argon2.Version ||
			storedHash.memoryKiB != argon2idMemoryKiB ||
			storedHash.iterations != argon2idIterations ||
			storedHash.parallelism != argon2idParallelism ||
			len(storedHash.derivedKey) != argon2idKeyLength
	}
	_, ok := decodeLegacyHash(encodedHash)
	return ok
}
