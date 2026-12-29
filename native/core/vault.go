package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
)

const keySize = 32

type record struct {
	Key []byte `json:"sealed_key"`
	Box []byte `json:"box"`
}

func cipherFor(key []byte) (cipher.AEAD, error) {
	if len(key) != keySize {
		return nil, errors.New("wrong key size")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func lock(level string, secret []byte, seal func(key []byte) ([]byte, error)) ([]byte, error) {
	key := make([]byte, keySize)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	box, err := cipherFor(key)
	if err != nil {
		return nil, err
	}
	sealed, err := seal(key)
	if err != nil {
		return nil, err
	}
	return json.Marshal(record{Key: sealed, Box: box.Seal(nil, nil, secret, []byte(level))})
}

func readRecord(data []byte) (record, error) {
	var r record
	if err := Decode(data, &r); err != nil || len(r.Key) == 0 || len(r.Box) == 0 {
		return r, errors.New("the saved sign-in is damaged")
	}
	return r, nil
}

func (r record) unlock(level string, key []byte) ([]byte, error) {
	defer clear(key)
	box, err := cipherFor(key)
	if err != nil {
		return nil, errors.New("the saved sign-in could not be opened")
	}
	secret, err := box.Open(nil, nil, r.Box, []byte(level))
	if err != nil {
		return nil, errors.New("the saved sign-in could not be opened")
	}
	return secret, nil
}
