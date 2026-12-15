package services

import (
	"bytes"
	"errors"
	"testing"
)

func TestCloudBackupChunkWire_fullChunkCarriesOnlyCiphertextAndTag(t *testing.T) {
	device, tenant := testKeys(t)
	plaintext := make([]byte, cloudBackupChunkSize+1)
	for i := range plaintext {
		plaintext[i] = byte(i % 251)
	}

	// Given a real full 8 MiB chunk followed by a one-byte chunk.
	header, chunks, err := SealCloudBackup(plaintext, CloudBackupMeta{}, device, tenant.PublicKey())
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if len(chunks) != 2 {
		t.Fatalf("chunk count = %d, want 2", len(chunks))
	}
	if got := len(chunks[0]); got != cloudBackupChunkSize+16 {
		t.Fatalf("full wire chunk length = %d, want %d (ciphertext+tag only)", got, cloudBackupChunkSize+16)
	}
	if got := len(chunks[1]); got != 1+16 {
		t.Fatalf("final wire chunk length = %d, want 17", got)
	}

	// The C4 framing round-trips, while index substitution and tampering fail authentication.
	got, err := OpenCloudBackup(header, chunks, device, "")
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("full-chunk round trip failed: err=%v equal=%v", err, bytes.Equal(got, plaintext))
	}
	swapped := append([][]byte(nil), chunks...)
	swapped[0], swapped[1] = swapped[1], swapped[0]
	if _, err := OpenCloudBackup(header, swapped, device, ""); err == nil {
		t.Fatal("chunks presented at the wrong index must fail")
	} else {
		var chunkErr *CloudBackupChunkError
		if !errors.As(err, &chunkErr) {
			t.Fatalf("wrong-index error type = %T, want CloudBackupChunkError", err)
		}
	}
	tampered := append([][]byte(nil), chunks...)
	tampered[1] = append([]byte(nil), chunks[1]...)
	tampered[1][len(tampered[1])-1] ^= 1
	if _, err := OpenCloudBackup(header, tampered, device, ""); err == nil {
		t.Fatal("tampered ciphertext/tag must fail")
	}
}

func TestCloudBackupKeyWrapping_retainsRandomNonceBaseline(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	aad := []byte("wrap-purpose")
	plaintext := []byte("data-key-material")
	first, err := sealWith(key, aad, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	second, err := sealWith(key, aad, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != len(plaintext)+12+16 || len(second) != len(first) {
		t.Fatalf("key wrapping must retain nonce+ciphertext+tag framing: %d, %d", len(first), len(second))
	}
	if bytes.Equal(first, second) {
		t.Fatal("key-wrapping nonces must remain random")
	}
	got, err := openWith(key, aad, first)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("random-nonce wrapping round trip failed: %v", err)
	}
}
