// Command interop checks Counterfoil against the Go implementations of the same
// formats, which share no code with it:
//
//	golang.org/x/mod/sumdb/note          signed notes and keys
//	github.com/transparency-dev/formats  tlog-proof files and cosignatures
//	github.com/transparency-dev/merkle   RFC 6962 hashing and proofs
//
// Usage:
//
//	interop verify <receipt> <log.pub> <witness.pub>   check a Counterfoil receipt
//	interop make <directory>                           write a receipt and keys for Counterfoil to check
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	fnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/formats/proof"
	mproof "github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"
)

const entryTag = "counterfoil-entry-v1\n"
const saltLen = 16

func main() {
	log.SetFlags(0)
	var err error
	switch args := os.Args[1:]; {
	case len(args) == 4 && args[0] == "verify":
		err = verify(args[1], args[2], args[3])
	case len(args) == 2 && args[0] == "make":
		err = makeReceipt(args[1])
	default:
		err = fmt.Errorf("usage: interop verify <receipt> <log.pub> <witness.pub> | interop make <directory>")
	}
	if err != nil {
		log.Fatal(err)
	}
}

func readLine(path string) (string, error) {
	data, err := os.ReadFile(path)
	return strings.TrimSpace(string(data)), err
}

func verify(receiptPath, logPath, witnessPath string) error {
	data, err := os.ReadFile(receiptPath)
	if err != nil {
		return err
	}
	logKey, err := readLine(logPath)
	if err != nil {
		return err
	}
	witnessKey, err := readLine(witnessPath)
	if err != nil {
		return err
	}
	logVerifier, err := note.NewVerifier(logKey)
	if err != nil {
		return err
	}
	witnessVerifier, err := fnote.NewVerifierForCosignatureV1(witnessKey)
	if err != nil {
		return err
	}

	var receipt proof.TLogProof
	if err := receipt.Unmarshal(data); err != nil {
		return err
	}
	if !bytes.Equal(receipt.Marshal(), data) {
		return fmt.Errorf("the Go library writes this receipt differently")
	}
	checkpoint, err := note.Open(receipt.Checkpoint, note.VerifierList(logVerifier, witnessVerifier))
	if err != nil {
		return err
	}
	if len(checkpoint.Sigs) != 2 {
		return fmt.Errorf("%d good signatures instead of 2", len(checkpoint.Sigs))
	}
	lines := strings.Split(checkpoint.Text, "\n")
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil {
		return err
	}
	root, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil {
		return err
	}
	leaf, ok := bytes.CutPrefix(receipt.ExtraData, []byte(entryTag))
	if !ok || len(leaf) < saltLen {
		return fmt.Errorf("no entry in the receipt")
	}
	var hashes [][]byte
	for _, hash := range receipt.Hashes {
		hashes = append(hashes, hash[:])
	}
	leafHash := rfc6962.DefaultHasher.HashLeaf(leaf)
	if err := mproof.VerifyInclusion(rfc6962.DefaultHasher, receipt.Index, size, leafHash, hashes, root); err != nil {
		return err
	}
	fmt.Printf("Go accepts entry %d of %s: %s\n", receipt.Index, lines[0], leaf[saltLen:])
	return nil
}

func makeReceipt(dir string) error {
	logSecret, logPublic, err := note.GenerateKey(rand.Reader, "go.example/log")
	if err != nil {
		return err
	}
	witnessSecret, witnessPublic, err := note.GenerateKey(rand.Reader, "go.example/witness")
	if err != nil {
		return err
	}
	if witnessPublic, err = fnote.VKeyToCosignatureV1(witnessPublic); err != nil {
		return err
	}
	logSigner, err := note.NewSigner(logSecret)
	if err != nil {
		return err
	}
	witnessSigner, err := fnote.NewSignerForCosignatureV1(witnessSecret)
	if err != nil {
		return err
	}

	// A log of two entries. The receipt is for the second one.
	hasher := rfc6962.DefaultHasher
	other := hasher.HashLeaf([]byte("some other entry"))
	leaf := append(bytes.Repeat([]byte{7}, saltLen), "made by Go"...)
	root := hasher.HashChildren(other, hasher.HashLeaf(leaf))
	text := fmt.Sprintf("go.example/log\n2\n%s\n", base64.StdEncoding.EncodeToString(root))
	checkpoint, err := note.Sign(&note.Note{Text: text}, logSigner, witnessSigner)
	if err != nil {
		return err
	}
	receipt := proof.TLogProof{
		Index:      1,
		Hashes:     [][32]byte{[32]byte(other)},
		Checkpoint: checkpoint,
		ExtraData:  append([]byte(entryTag), leaf...),
	}
	for name, content := range map[string]string{
		"receipt":     string(receipt.Marshal()),
		"log.key":     logSecret + "\n",
		"log.pub":     logPublic + "\n",
		"witness.pub": witnessPublic + "\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}
