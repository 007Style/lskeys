package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func pemOf(typ string, der []byte, hdr map[string]string) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der, Headers: hdr})
}

func TestParsePrivatePKCS1(t *testing.T) {
	r, _ := rsa.GenerateKey(rand.Reader, 1024)
	k, blob, ok := parsePrivate(pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(r), nil))
	if !ok || k.Type != "rsa" || k.Bits != 1024 || k.Pass != "NO" || blob == nil {
		t.Fatalf("%+v", k)
	}
	analyse(&k, 730, time.Now())
	if !contains(k.Findings, "weak-key") || !contains(k.Findings, "no-passphrase") {
		t.Errorf("findings %v", k.Findings)
	}
}

func TestParsePrivateEncryptedLegacy(t *testing.T) {
	k, _, ok := parsePrivate(pemOf("RSA PRIVATE KEY", []byte("xxxxxxxx"), map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"}))
	if !ok || k.Pass != "yes" || k.Type != "rsa" {
		t.Fatalf("%+v", k)
	}
}

func TestParsePrivatePKCS8AndEC(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(ed)
	k, blob, ok := parsePrivate(pemOf("PRIVATE KEY", der, nil))
	if !ok || k.Type != "ed25519" || k.Pass != "NO" || blob == nil {
		t.Fatalf("%+v", k)
	}
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ed2, _ := x509.MarshalECPrivateKey(e)
	k, blob, ok = parsePrivate(pemOf("EC PRIVATE KEY", ed2, nil))
	if !ok || k.Type != "ecdsa" || k.Bits != 256 || blob == nil {
		t.Fatalf("%+v", k)
	}
	if _, _, ok := parsePrivate([]byte("hello")); ok {
		t.Error("garbage accepted")
	}
}

// buildOpenSSH assembles a minimal openssh-key-v1 file with the given cipher.
func buildOpenSSH(cipher string, pub []byte) []byte {
	b := []byte("openssh-key-v1\x00")
	b = putStr(b, []byte(cipher))
	b = putStr(b, []byte("none"))
	b = putStr(b, nil)
	b = append(b, 0, 0, 0, 1)
	b = putStr(b, pub)
	b = putStr(b, []byte("privatepart"))
	return pemOf("OPENSSH PRIVATE KEY", b, nil)
}

func TestOpenSSHFormat(t *testing.T) {
	pk, _, _ := ed25519.GenerateKey(rand.Reader)
	pub := ed25519Blob(pk)
	k, blob, ok := parsePrivate(buildOpenSSH("none", pub))
	if !ok || k.Type != "ed25519" || k.Pass != "NO" || fingerprint(blob) != k.Fp {
		t.Fatalf("%+v", k)
	}
	k, _, _ = parsePrivate(buildOpenSSH("aes256-ctr", pub))
	if k.Pass != "yes" {
		t.Errorf("encrypted: %+v", k)
	}
	sk := putStr(putStr(nil, []byte("sk-ssh-ed25519@openssh.com")), pk)
	k, _, _ = parsePrivate(buildOpenSSH("none", sk))
	if k.Pass != "hw" || k.Type != "sk-ed25519" {
		t.Errorf("hardware: %+v", k)
	}
}

func TestPubInfo(t *testing.T) {
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	typ, bits, ok := pubInfo(rsaBlob(&r.PublicKey))
	if !ok || typ != "rsa" || bits != 2048 {
		t.Fatalf("%s %d", typ, bits)
	}
	e, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	typ, bits, _ = pubInfo(ecdsaBlob(&e.PublicKey))
	if typ != "ecdsa" || bits != 384 {
		t.Fatalf("%s %d", typ, bits)
	}
	if _, _, ok := pubInfo([]byte{0, 0}); ok {
		t.Error("short blob accepted")
	}
}

func TestParsePPK(t *testing.T) {
	pk, _, _ := ed25519.GenerateKey(rand.Reader)
	pub := base64.StdEncoding.EncodeToString(ed25519Blob(pk))
	txt := "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nComment: me\nPublic-Lines: 1\n" + pub + "\nPrivate-Lines: 1\nxx\n"
	k, _, ok := parsePrivate([]byte(txt))
	if !ok || k.Type != "ed25519" || k.Pass != "yes" || k.Fp == "" {
		t.Fatalf("%+v", k)
	}
	k, _, _ = parsePrivate([]byte(strings.Replace(txt, "aes256-cbc", "none", 1)))
	if k.Pass != "NO" {
		t.Errorf("%+v", k)
	}
}

func TestScanConfig(t *testing.T) {
	cfg := "Host github.com gh\n  IdentityFile ~/.ssh/id_gh\n\nHost *\n  IdentityFile \"~/.ssh/id_all\"\nMatch host x\n  IdentityFile /abs/key\nInclude conf.d/*\n"
	out := map[string][]string{}
	var inc []string
	scanConfig(cfg, "/home/me", out, func(p string) { inc = append(inc, p) })
	if got := out[filepath.Clean("/home/me/.ssh/id_gh")]; len(got) != 2 || got[0] != "github.com" {
		t.Errorf("gh: %v", out)
	}
	if got := out[filepath.Clean("/home/me/.ssh/id_all")]; len(got) != 1 || got[0] != "*" {
		t.Errorf("all: %v", out)
	}
	if len(out[filepath.Clean("/abs/key")]) != 1 || len(inc) != 1 || inc[0] != "conf.d/*" {
		t.Errorf("match/include: %v %v", out, inc)
	}
}

func TestParseAgent(t *testing.T) {
	m := parseAgent("256 SHA256:abc123 me@host (ED25519)\n3072 SHA256:def456 other (RSA)\nThe agent has no identities.\n")
	if len(m) != 2 || !m["SHA256:abc123"] {
		t.Fatalf("%v", m)
	}
}

func TestParseAuthorized(t *testing.T) {
	r, _ := rsa.GenerateKey(rand.Reader, 1024)
	line := "from=\"10.0.0.1\",no-pty ssh-rsa " + base64.StdEncoding.EncodeToString(rsaBlob(&r.PublicKey)) + " old laptop\n# comment\n\nnot a key\n"
	ks := parseAuthorized(line, "authorized_keys")
	if len(ks) != 1 || ks[0].Bits != 1024 || !strings.Contains(ks[0].Name, "authorized_keys:1") {
		t.Fatalf("%+v", ks)
	}
	analyse(&ks[0], 730, time.Now())
	if !contains(ks[0].Findings, "weak-key") || contains(ks[0].Findings, "old") {
		t.Errorf("findings %v", ks[0].Findings)
	}
}

func TestParseGPG(t *testing.T) {
	exp := strconv.FormatInt(time.Now().Add(-48*time.Hour).Unix(), 10)
	out := "sec:u:255:22:ABCD1234ABCD1234:1500000000:" + exp + ":::::::::\nfpr:::::::::AAAABBBBCCCCDDDD:\nuid:u::::1500000000::HASH::Me <me@x.com>::::::::::0:\n" +
		"sec:u:4096:1:1111222233334444:1700000000::::::::::\nfpr:::::::::FFFF:\nuid:u::::1700000000::H::Other <o@x.com>:::::::::0:\n" +
		"ssb:u:255:18:ZZ:1500000000::::::::::\nfpr:::::::::SUBFPR:\n"
	ks := parseGPG(out)
	if len(ks) != 2 || ks[0].Type != "ed25519" || ks[0].Fp != "AAAABBBBCCCCDDDD" || !strings.HasPrefix(ks[0].Name, "Me <me@x.com>") {
		t.Fatalf("%+v", ks)
	}
	if ks[1].Type != "rsa" || ks[1].Bits != 4096 || ks[1].Fp != "FFFF" {
		t.Fatalf("%+v", ks[1])
	}
	analyse(&ks[0], 730, time.Now())
	if !contains(ks[0].Findings, "expired") {
		t.Errorf("findings %v", ks[0].Findings)
	}
}

func TestAnalyse(t *testing.T) {
	now := time.Now()
	k := key{Kind: "ssh", Type: "ed25519", Bits: 256, Pass: "yes", When: now.AddDate(-3, 0, 0), Loose: true}
	analyse(&k, 730, now)
	if len(k.Findings) != 2 || !contains(k.Findings, "old") || !contains(k.Findings, "loose-perms") {
		t.Errorf("%v", k.Findings)
	}
	g := key{Kind: "gpg", Expires: now.Add(10 * 24 * time.Hour)}
	analyse(&g, 730, now)
	if !contains(g.Findings, "expiring") {
		t.Errorf("%v", g.Findings)
	}
	d := key{Kind: "ssh", Type: "dsa", Pass: "yes"}
	analyse(&d, 730, now)
	if !contains(d.Findings, "weak-key") {
		t.Errorf("%v", d.Findings)
	}
}

func TestAgeStr(t *testing.T) {
	now := time.Now()
	for d, want := range map[int]string{0: "today", 10: "10d", 200: "6mo", 1100: "3.0y"} {
		if got := ageStr(now.AddDate(0, 0, -d), now); got != want {
			t.Errorf("%d: %s != %s", d, got, want)
		}
	}
	if ageStr(time.Time{}, now) != "-" {
		t.Error("zero time")
	}
}

// TestCollectSSH uses real ssh-keygen output where available.
func TestCollectSSH(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	dir := t.TempDir()
	gen := func(name string, args ...string) {
		a := append([]string{"-q", "-f", filepath.Join(dir, name), "-C", name}, args...)
		if out, err := exec.Command("ssh-keygen", a...).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %v: %v %s", a, err, out)
		}
	}
	gen("id_plain", "-t", "ed25519", "-N", "")
	gen("id_secret", "-t", "ed25519", "-N", "hunter2")
	gen("id_rsa_enc", "-t", "rsa", "-b", "2048", "-N", "passw0rd", "-m", "PEM")
	os.WriteFile(filepath.Join(dir, "known_hosts"), []byte("x"), 0o600)
	os.Chmod(filepath.Join(dir, "id_plain"), 0o644)
	abs, _ := filepath.Abs(filepath.Join(dir, "id_plain"))
	ks := collectSSH(dir, map[string][]string{filepath.Clean(abs): {"github.com"}}, map[string]bool{})
	if len(ks) != 3 {
		t.Fatalf("want 3 keys, got %d: %+v", len(ks), ks)
	}
	by := map[string]key{}
	for _, k := range ks {
		by[filepath.Base(k.Name)] = k
	}
	if p := by["id_plain"]; p.Pass != "NO" || p.Type != "ed25519" || !p.Loose || len(p.Hosts) != 1 {
		t.Errorf("plain %+v", p)
	}
	if s := by["id_secret"]; s.Pass != "yes" || s.Type != "ed25519" || s.Fp == "" {
		t.Errorf("secret %+v", s)
	}
	if r := by["id_rsa_enc"]; r.Pass != "yes" || r.Type != "rsa" || r.Bits != 2048 || r.Fp == "" {
		t.Errorf("rsa %+v", r)
	}
	// The fingerprint must match ssh-keygen's own.
	out, _ := exec.Command("ssh-keygen", "-lf", filepath.Join(dir, "id_secret.pub")).Output()
	if !strings.Contains(string(out), by["id_secret"].Fp) {
		t.Errorf("fingerprint mismatch: %s vs %s", out, by["id_secret"].Fp)
	}
	agent := map[string]bool{by["id_secret"].Fp: true}
	for _, k := range collectSSH(dir, nil, agent) {
		if filepath.Base(k.Name) == "id_secret" && !k.InAgent {
			t.Error("agent match missed")
		}
	}
}
