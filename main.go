package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const version = "1.0.0"

var toolName = "lskeys"

// ═══ MODEL ═══

type key struct {
	Kind     string // ssh | authorized | gpg
	Name     string // path, path:line, or gpg user id
	Path     string // cleaned absolute path (ssh only), used to match ssh_config
	Type     string // rsa | ed25519 | ecdsa | dsa | sk-ed25519 | sk-ecdsa ...
	Bits     int    // 0 = unknown
	Pass     string // yes | NO | hw | ? | -
	When     time.Time
	Expires  time.Time
	Fp       string
	Hosts    []string
	InAgent  bool
	Loose    bool
	Findings []string
}

var (
	dirF    = flag.String("d", "", "scan `DIR` (comma-separated) instead of ~/.ssh")
	ageF    = flag.Int("age", 730, "flag keys older than `DAYS`")
	warnF   = flag.Bool("w", false, "only keys with warnings; exit 1 if any")
	verbose = flag.Bool("v", false, "show full fingerprints")
	noGPG   = flag.Bool("no-gpg", false, "skip GPG keys")
	nameF   = flag.String("c", "", "only keys whose name, host or fingerprint contains `TEXT`")
	kindF   = flag.String("k", "", "only this `KIND` (ssh, authorized, gpg)")
)

const help = `USAGE
    lskeys [-w] [-d DIR] [-age DAYS] [-k KIND] [-c TEXT] [-v] [-no-gpg]

Audits the SSH and GPG keys on this machine: type, size, whether the private
key has a passphrase, how old it is, whether it is loaded in ssh-agent, which
hosts reference it, and what is wrong with it. Also checks authorized_keys
for weak keys. Nothing is ever changed, and no private key material is read
beyond its header.

WARNINGS (-w to show only these)
    no-passphrase  private key is stored unencrypted
    weak-key       RSA under 2048 bits, or DSA
    old            file older than -age days (default 730)
    loose-perms    private key readable by group or others (Unix)
    expired        GPG key past its expiry date
    expiring       GPG key expires within 30 days

OPTIONS
    -w        Only keys with warnings; exit 1 if any
    -d DIR    Scan DIR (comma-separated list) instead of ~/.ssh
    -age N    "old" threshold in days (default 730)
    -k KIND   One kind: ssh, authorized or gpg
    -c TEXT   Name, host or fingerprint contains TEXT
    -v        Show full fingerprints
    -no-gpg   Skip GPG
    -V / -h   Version / help

COLUMNS
    PASS      yes = encrypted, NO = unencrypted, hw = hardware-backed
              (FIDO) key, ? = not knowable (GPG keys live in gpg-agent)
    AGE       from the key file's modification time (an approximation: it is
              the date the file last changed, not necessarily the key's birth)
    AGENT     loaded = currently held by ssh-agent
    HOSTS     Host blocks in ~/.ssh/config that name this key as IdentityFile

EXAMPLES
    lskeys
    lskeys -w                  # anything I should fix? (exit 1 if so)
    lskeys -c github
    lskeys -d ~/old-backup/.ssh -age 365`

// ═══ SSH WIRE FORMAT ═══

// sshStr reads one length-prefixed string.
func sshStr(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func putStr(dst []byte, s []byte) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	return append(append(dst, l[:]...), s...)
}

func putMpint(dst []byte, n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return putStr(dst, b)
}

// pubInfo reads an SSH public-key blob and returns a friendly type and size.
func pubInfo(blob []byte) (typ string, bits int, ok bool) {
	kt, rest, ok := sshStr(blob)
	if !ok {
		return "", 0, false
	}
	switch t := string(kt); {
	case t == "ssh-rsa":
		_, rest, ok = sshStr(rest) // e
		if !ok {
			return "", 0, false
		}
		n, _, ok := sshStr(rest)
		if !ok {
			return "", 0, false
		}
		return "rsa", new(big.Int).SetBytes(n).BitLen(), true
	case t == "ssh-dss":
		p, _, ok := sshStr(rest)
		if !ok {
			return "", 0, false
		}
		return "dsa", new(big.Int).SetBytes(p).BitLen(), true
	case t == "ssh-ed25519":
		return "ed25519", 256, true
	case t == "sk-ssh-ed25519@openssh.com":
		return "sk-ed25519", 256, true
	case t == "sk-ecdsa-sha2-nistp256@openssh.com":
		return "sk-ecdsa", 256, true
	case strings.HasPrefix(t, "ecdsa-sha2-nistp"):
		b, _ := strconv.Atoi(strings.TrimPrefix(t, "ecdsa-sha2-nistp"))
		return "ecdsa", b, true
	}
	return string(kt), 0, true
}

func fingerprint(blob []byte) string {
	h := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

func isKeyType(t string) bool {
	for _, p := range []string{"ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

// parsePubLine reads an OpenSSH public-key line (also authorized_keys lines,
// which may start with options).
func parsePubLine(line string) (blob []byte, typ, comment string, ok bool) {
	f := strings.Fields(line)
	for i, t := range f {
		if !isKeyType(t) || i+1 >= len(f) {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(f[i+1])
		if err != nil || len(b) < 8 {
			continue
		}
		return b, t, strings.Join(f[i+2:], " "), true
	}
	return nil, "", "", false
}

// ═══ PRIVATE KEY FILES ═══

// opensshCipher returns the cipher name and public blob from an
// "OPENSSH PRIVATE KEY" body.
func opensshHeader(b []byte) (cipher string, pub []byte, ok bool) {
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(b, []byte(magic)) {
		return "", nil, false
	}
	b = b[len(magic):]
	c, b, ok := sshStr(b)
	if !ok {
		return "", nil, false
	}
	if _, b, ok = sshStr(b); !ok { // kdf name
		return "", nil, false
	}
	if _, b, ok = sshStr(b); !ok { // kdf options
		return "", nil, false
	}
	if len(b) < 4 || binary.BigEndian.Uint32(b) < 1 {
		return "", nil, false
	}
	pub, _, ok = sshStr(b[4:])
	return string(c), pub, ok
}

func rsaBlob(p *rsa.PublicKey) []byte {
	b := putStr(nil, []byte("ssh-rsa"))
	b = putMpint(b, big.NewInt(int64(p.E)))
	return putMpint(b, p.N)
}

func ed25519Blob(p ed25519.PublicKey) []byte {
	return putStr(putStr(nil, []byte("ssh-ed25519")), []byte(p))
}

func ecdsaBlob(p *ecdsa.PublicKey) []byte {
	bits := p.Curve.Params().BitSize
	name := "nistp" + strconv.Itoa(bits)
	var pt []byte
	if e, err := p.ECDH(); err == nil {
		pt = e.Bytes()
	}
	b := putStr(nil, []byte("ecdsa-sha2-"+name))
	b = putStr(b, []byte(name))
	return putStr(b, pt)
}

// parsePrivate identifies a private key file from its contents. blob is the
// public blob when it can be derived (used for the fingerprint).
func parsePrivate(data []byte) (k key, blob []byte, ok bool) {
	k.Kind = "ssh"
	if bytes.HasPrefix(data, []byte("PuTTY-User-Key-File-")) {
		return parsePPK(string(data))
	}
	p, _ := pem.Decode(data)
	if p == nil {
		return k, nil, false
	}
	enc := strings.Contains(p.Headers["Proc-Type"], "ENCRYPTED")
	switch p.Type {
	case "OPENSSH PRIVATE KEY":
		c, pub, ok := opensshHeader(p.Bytes)
		if !ok {
			return k, nil, false
		}
		t, bits, _ := pubInfo(pub)
		k.Type, k.Bits, k.Fp = t, bits, fingerprint(pub)
		switch {
		case strings.HasPrefix(t, "sk-"):
			k.Pass = "hw"
		case c == "none":
			k.Pass = "NO"
		default:
			k.Pass = "yes"
		}
		return k, pub, true
	case "RSA PRIVATE KEY":
		k.Type, k.Pass = "rsa", passOf(enc)
		if !enc {
			if r, err := x509.ParsePKCS1PrivateKey(p.Bytes); err == nil {
				k.Bits = r.N.BitLen()
				blob = rsaBlob(&r.PublicKey)
			}
		}
		return k, blob, true
	case "EC PRIVATE KEY":
		k.Type, k.Pass = "ecdsa", passOf(enc)
		if !enc {
			if e, err := x509.ParseECPrivateKey(p.Bytes); err == nil {
				k.Bits = e.Curve.Params().BitSize
				blob = ecdsaBlob(&e.PublicKey)
			}
		}
		return k, blob, true
	case "DSA PRIVATE KEY":
		k.Type, k.Bits, k.Pass = "dsa", 1024, passOf(enc)
		return k, nil, true
	case "ENCRYPTED PRIVATE KEY":
		k.Pass = "yes"
		return k, nil, true
	case "PRIVATE KEY":
		k.Pass = "NO"
		pk, err := x509.ParsePKCS8PrivateKey(p.Bytes)
		if err != nil {
			return k, nil, true
		}
		switch v := pk.(type) {
		case *rsa.PrivateKey:
			k.Type, k.Bits, blob = "rsa", v.N.BitLen(), rsaBlob(&v.PublicKey)
		case *ecdsa.PrivateKey:
			k.Type, k.Bits, blob = "ecdsa", v.Curve.Params().BitSize, ecdsaBlob(&v.PublicKey)
		case ed25519.PrivateKey:
			k.Type, k.Bits, blob = "ed25519", 256, ed25519Blob(v.Public().(ed25519.PublicKey))
		}
		return k, blob, true
	}
	return k, nil, false
}

func passOf(enc bool) string {
	if enc {
		return "yes"
	}
	return "NO"
}

// parsePPK reads a PuTTY .ppk file header and public part.
func parsePPK(text string) (k key, blob []byte, ok bool) {
	k.Kind, k.Pass = "ssh", "?"
	lines := strings.Split(strings.ReplaceAll(text, "\r", ""), "\n")
	for i := 0; i < len(lines); i++ {
		name, val, found := strings.Cut(lines[i], ":")
		if !found {
			continue
		}
		val = strings.TrimSpace(val)
		switch {
		case strings.HasPrefix(name, "PuTTY-User-Key-File-"):
			ok = true
		case name == "Encryption":
			k.Pass = passOf(val != "none")
		case name == "Public-Lines":
			n, _ := strconv.Atoi(val)
			if i+n < len(lines) && n > 0 {
				blob, _ = base64.StdEncoding.DecodeString(strings.Join(lines[i+1:i+1+n], ""))
			}
		}
	}
	if len(blob) > 0 {
		k.Type, k.Bits, _ = pubInfo(blob)
		k.Fp = fingerprint(blob)
	}
	return k, blob, ok
}

// ═══ SSH CONFIG, AGENT, AUTHORIZED_KEYS ═══

func expandPath(p, home string) string {
	p = strings.Trim(p, `"`)
	switch {
	case p == "~":
		p = home
	case strings.HasPrefix(p, "~/"):
		p = filepath.Join(home, p[2:])
	}
	p = strings.ReplaceAll(p, "%d", home)
	return filepath.Clean(p)
}

// scanConfig records, for each IdentityFile in an ssh_config, the Host
// patterns it appears under. onInclude (may be nil) is called for Include.
func scanConfig(text, home string, out map[string][]string, onInclude func(pattern string)) {
	cur := []string{"*"}
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		i := strings.IndexAny(ln, " \t=")
		if i < 0 {
			continue
		}
		kw, rest := strings.ToLower(ln[:i]), strings.TrimSpace(strings.TrimLeft(ln[i:], " \t="))
		switch kw {
		case "host":
			cur = nil
			for _, h := range strings.Fields(rest) {
				if !strings.HasPrefix(h, "!") {
					cur = append(cur, strings.Trim(h, `"`))
				}
			}
		case "match":
			cur = []string{"(match)"}
		case "include":
			if onInclude != nil {
				for _, pat := range strings.Fields(rest) {
					onInclude(strings.Trim(pat, `"`))
				}
			}
		case "identityfile":
			p := expandPath(rest, home)
			for _, h := range cur {
				if !contains(out[p], h) {
					out[p] = append(out[p], h)
				}
			}
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func loadConfig(sshDir, home string, depth int, file string, out map[string][]string) {
	b, err := os.ReadFile(file)
	if err != nil || depth > 4 {
		return
	}
	scanConfig(string(b), home, out, func(pat string) {
		if !filepath.IsAbs(pat) {
			pat = filepath.Join(sshDir, pat)
		}
		m, _ := filepath.Glob(pat)
		for _, f := range m {
			loadConfig(sshDir, home, depth+1, f, out)
		}
	})
}

// parseAgent returns the fingerprints listed by `ssh-add -l`.
func parseAgent(out string) map[string]bool {
	res := map[string]bool{}
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) >= 2 && strings.HasPrefix(f[1], "SHA256:") {
			res[f[1]] = true
		}
	}
	return res
}

// parseAuthorized reads authorized_keys text into keys (weak ones get flagged by analyse).
func parseAuthorized(text, name string) []key {
	var res []key
	for i, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		blob, _, comment, ok := parsePubLine(ln)
		if !ok {
			continue
		}
		t, bits, _ := pubInfo(blob)
		n := name + ":" + strconv.Itoa(i+1)
		if comment != "" {
			n += " (" + trunc(comment, 30) + ")"
		}
		res = append(res, key{Kind: "authorized", Name: n, Type: t, Bits: bits, Pass: "-", Fp: fingerprint(blob)})
	}
	return res
}

// ═══ GPG ═══

// parseGPG reads `gpg --list-secret-keys --with-colons`.
func parseGPG(out string) []key {
	var res []key
	var cur *key
	flush := func() {
		if cur != nil {
			res = append(res, *cur)
			cur = nil
		}
	}
	needFpr, needUID := false, false
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Split(ln, ":")
		switch f[0] {
		case "sec":
			flush()
			if len(f) < 7 || f[1] == "r" {
				continue
			}
			bits, _ := strconv.Atoi(f[2])
			k := key{Kind: "gpg", Name: "gpg:" + f[4], Type: gpgAlgo(f[3]), Bits: bits, Pass: "?"}
			if ts, err := strconv.ParseInt(f[5], 10, 64); err == nil {
				k.When = time.Unix(ts, 0)
			}
			if len(f) > 6 && f[6] != "" {
				if ts, err := strconv.ParseInt(f[6], 10, 64); err == nil {
					k.Expires = time.Unix(ts, 0)
				}
			}
			cur, needFpr, needUID = &k, true, true
		case "fpr":
			if cur != nil && needFpr && len(f) > 9 {
				cur.Fp, needFpr = f[9], false
			}
		case "uid":
			if cur != nil && needUID && len(f) > 9 {
				cur.Name, needUID = f[9]+" ["+cur.Name[4:]+"]", false
			}
		}
	}
	flush()
	return res
}

func gpgAlgo(n string) string {
	switch n {
	case "1", "2", "3":
		return "rsa"
	case "17":
		return "dsa"
	case "18":
		return "ecdh"
	case "19":
		return "ecdsa"
	case "22":
		return "ed25519"
	case "16":
		return "elgamal"
	}
	return "algo" + n
}

// ═══ ANALYSIS ═══

func analyse(k *key, ageDays int, now time.Time) {
	add := func(f string) { k.Findings = append(k.Findings, f) }
	if k.Kind == "ssh" && k.Pass == "NO" {
		add("no-passphrase")
	}
	if k.Type == "dsa" || (k.Type == "rsa" && k.Bits > 0 && k.Bits < 2048) {
		add("weak-key")
	}
	if k.Kind != "authorized" && !k.When.IsZero() && now.Sub(k.When) > time.Duration(ageDays)*24*time.Hour {
		add("old")
	}
	if k.Loose {
		add("loose-perms")
	}
	if !k.Expires.IsZero() {
		switch {
		case k.Expires.Before(now):
			add("expired")
		case k.Expires.Before(now.Add(30 * 24 * time.Hour)):
			add("expiring")
		}
	}
}

func ageStr(t, now time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := int(now.Sub(t).Hours() / 24)
	switch {
	case d < 1:
		return "today"
	case d < 90:
		return fmt.Sprintf("%dd", d)
	case d < 730:
		return fmt.Sprintf("%dmo", d/30)
	}
	return fmt.Sprintf("%.1fy", float64(d)/365.25)
}

// ═══ COLLECTION ═══

var skipNames = map[string]bool{"known_hosts": true, "known_hosts.old": true, "config": true,
	"authorized_keys": true, "authorized_keys2": true, "environment": true, "rc": true}

func collectSSH(dir string, cfg map[string][]string, agent map[string]bool) []key {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var res []key
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || skipNames[name] || strings.HasSuffix(name, ".pub") {
			continue
		}
		path := filepath.Join(dir, name)
		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 64*1024 {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		k, blob, ok := parsePrivate(data)
		if !ok {
			continue
		}
		abs, _ := filepath.Abs(path)
		k.Name, k.Path, k.When = path, filepath.Clean(abs), fi.ModTime()
		k.Loose = runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0
		// A sibling .pub fills in what an encrypted key cannot tell us.
		if pb, err := os.ReadFile(path + ".pub"); err == nil {
			if b, _, _, ok := parsePubLine(string(pb)); ok {
				blob = b
				if t, bits, ok := pubInfo(b); ok {
					if k.Type == "" || k.Bits == 0 {
						k.Type, k.Bits = t, bits
					}
				}
			}
		}
		if blob != nil {
			k.Fp = fingerprint(blob)
		}
		k.InAgent = k.Fp != "" && agent[k.Fp]
		k.Hosts = cfg[k.Path]
		res = append(res, k)
	}
	return res
}

func collectAuthorized(dir string) []key {
	var res []key
	for _, n := range []string{"authorized_keys", "authorized_keys2"} {
		if b, err := os.ReadFile(filepath.Join(dir, n)); err == nil {
			res = append(res, parseAuthorized(string(b), filepath.Join(dir, n))...)
		}
	}
	return res
}

func gpgHome() string {
	if h := os.Getenv("GNUPGHOME"); h != "" {
		return h
	}
	home, _ := os.UserHomeDir()
	for _, p := range []string{filepath.Join(home, ".gnupg"), filepath.Join(os.Getenv("APPDATA"), "gnupg")} {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			return p
		}
	}
	return ""
}

func collectGPG() []key {
	// Only run gpg when a keyring already exists: gpg creates ~/.gnupg on first use.
	if !have("gpg") || gpgHome() == "" {
		return nil
	}
	out, err := run(10*time.Second, "gpg", "--batch", "--no-tty", "--list-secret-keys", "--with-colons", "--with-fingerprint")
	if err != nil {
		return nil
	}
	return parseGPG(out)
}

func tilde(p, home string) string {
	if home != "" && strings.HasPrefix(p, home) {
		return "~" + p[len(home):]
	}
	return p
}

func main() {
	parse(help)
	home, _ := os.UserHomeDir()
	dirs := []string{filepath.Join(home, ".ssh")}
	if *dirF != "" {
		dirs = nil
		for _, d := range strings.Split(*dirF, ",") {
			if d = strings.TrimSpace(d); d != "" {
				dirs = append(dirs, d)
			}
		}
	}
	cfg := map[string][]string{}
	agent := map[string]bool{}
	if have("ssh-add") {
		if o, err := run(5*time.Second, "ssh-add", "-l"); err == nil {
			agent = parseAgent(o)
		}
	}
	var all []key
	for _, d := range dirs {
		if _, err := os.Stat(d); err != nil {
			die("cannot read %s", d)
		}
		loadConfig(d, home, 0, filepath.Join(d, "config"), cfg)
		all = append(all, collectSSH(d, cfg, agent)...)
		all = append(all, collectAuthorized(d)...)
	}
	if !*noGPG && *dirF == "" {
		all = append(all, collectGPG()...)
	}
	now := time.Now()
	var sel []key
	bad := 0
	for i := range all {
		k := &all[i]
		analyse(k, *ageF, now)
		if *kindF != "" && k.Kind != strings.ToLower(*kindF) {
			continue
		}
		hay := strings.ToLower(k.Name + " " + strings.Join(k.Hosts, " ") + " " + k.Fp)
		if *nameF != "" && !strings.Contains(hay, strings.ToLower(*nameF)) {
			continue
		}
		if len(k.Findings) > 0 {
			bad++
		} else if *warnF {
			continue
		}
		sel = append(sel, *k)
	}
	sort.SliceStable(sel, func(i, j int) bool {
		if sel[i].Kind != sel[j].Kind {
			return sel[i].Kind < sel[j].Kind
		}
		return sel[i].Name < sel[j].Name
	})
	if len(sel) == 0 {
		if *warnF {
			fmt.Println(green("No problems found.") + " Every key looks fine.")
		} else {
			fmt.Fprintln(os.Stderr, toolName+": no keys found")
		}
		return
	}
	hdr := []string{"KIND", "KEY", "TYPE", "BITS", "PASS", "AGE", "AGENT", "HOSTS"}
	if *verbose {
		hdr = append(hdr, "FINGERPRINT")
	}
	hdr = append(hdr, "WARNING")
	rows := make([][]string, 0, len(sel))
	for _, k := range sel {
		bits := "?"
		if k.Bits > 0 {
			bits = strconv.Itoa(k.Bits)
		}
		typ := k.Type
		if typ == "" {
			typ = "?"
		}
		pass := k.Pass
		switch pass {
		case "NO":
			pass = red(pass)
		case "yes", "hw":
			pass = green(pass)
		default:
			pass = dim(pass)
		}
		agentCol := dim("-")
		if k.InAgent {
			agentCol = green("loaded")
		}
		hosts := "-"
		if len(k.Hosts) > 0 {
			hosts = trunc(strings.Join(k.Hosts, ","), 30)
		} else if k.Kind == "ssh" && isDefaultName(filepath.Base(k.Name)) {
			hosts = dim("(default: any host)")
		}
		row := []string{k.Kind, trunc(tilde(k.Name, home), 46), typ, bits, pass, ageStr(k.When, now), agentCol, hosts}
		if *verbose {
			row = append(row, k.Fp)
		}
		w := ""
		if len(k.Findings) > 0 {
			w = yellow(strings.Join(k.Findings, ","))
		}
		rows = append(rows, append(row, w))
	}
	table(hdr, rows, map[int]bool{3: true})
	if bad > 0 {
		fmt.Fprintf(os.Stderr, "\n%s %d key(s) with warnings\n", red("!"), bad)
	}
	if *warnF && bad > 0 {
		os.Exit(1)
	}
}

func isDefaultName(n string) bool {
	switch n {
	case "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk":
		return true
	}
	return false
}
