package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// ═══ SHARED HELPERS ═══

const tagline = "From the minds of IBM Bob & Daneyand..."

var useColor = detectColor()

func detectColor() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	if runtime.GOOS == "windows" {
		return os.Getenv("WT_SESSION") != "" || os.Getenv("TERM") != "" || os.Getenv("ANSICON") != ""
	}
	return true
}

func paint(code, s string) string {
	if !useColor {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func bold(s string) string   { return paint("1", s) }
func red(s string) string    { return paint("31", s) }
func green(s string) string  { return paint("32", s) }
func yellow(s string) string { return paint("33", s) }
func cyan(s string) string   { return paint("36", s) }
func dim(s string) string    { return paint("2", s) }

// run executes a command with a timeout and returns trimmed stdout.
func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil && out.Len() == 0 {
		return "", fmt.Errorf("%s: %v %s", name, err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimRight(out.String(), "\r\n"), nil
}

func have(name string) bool { _, err := exec.LookPath(name); return err == nil }

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", toolName, fmt.Sprintf(format, a...))
	os.Exit(1)
}

func unsupported(what string) {
	fmt.Fprintf(os.Stderr, "%s: %s is not supported on %s\n", toolName, what, runtime.GOOS)
	os.Exit(2)
}

func visLen(s string) int {
	n, esc := 0, false
	for _, r := range s {
		switch {
		case r == 0x1b:
			esc = true
		case esc && r == 'm':
			esc = false
		case !esc:
			n++
		}
	}
	return n
}

// table prints aligned columns; right[i] right-aligns column i.
func table(headers []string, rows [][]string, right map[int]bool) {
	w := make([]int, len(headers))
	for i, h := range headers {
		w[i] = visLen(h)
	}
	for _, r := range rows {
		for i := range headers {
			if i < len(r) && visLen(r[i]) > w[i] {
				w[i] = visLen(r[i])
			}
		}
	}
	pad := func(s string, i int) string {
		sp := strings.Repeat(" ", w[i]-visLen(s))
		if right[i] {
			return sp + s
		}
		return s + sp
	}
	var b strings.Builder
	for i, h := range headers {
		b.WriteString(bold(pad(h, i)))
		if i < len(headers)-1 {
			b.WriteString("  ")
		}
	}
	fmt.Println(strings.TrimRight(b.String(), " "))
	for _, r := range rows {
		b.Reset()
		for i := range headers {
			c := ""
			if i < len(r) {
				c = r[i]
			}
			if i == len(headers)-1 && !right[i] {
				b.WriteString(c)
			} else {
				b.WriteString(pad(c, i))
				b.WriteString("  ")
			}
		}
		fmt.Println(strings.TrimRight(b.String(), " "))
	}
}

func human(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(u), 0
	for m := n / u; m >= u; m /= u {
		div *= u
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// parse wires up -h / -V and returns the remaining positional args.
// `help` is the tool's full help text (tagline is appended automatically).
func parse(help string) []string {
	showV := flag.Bool("V", false, "show version and exit")
	flag.Usage = func() {
		fmt.Printf("%s %s\n\n%s\n\n%s\n", toolName, version, strings.TrimSpace(help), tagline)
	}
	flag.CommandLine.SetOutput(os.Stderr)
	flag.Parse()
	if *showV {
		fmt.Printf("%s %s\n", toolName, version)
		os.Exit(0)
	}
	return flag.Args()
}
