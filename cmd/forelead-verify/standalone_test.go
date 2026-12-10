package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The verifier is meant to be built and published on its own: this command,
// its page, and the packages they need. These tests keep that set closed and offline, for
// every system the command is built for and for the page's WebAssembly.

// published are the directories of the verifier, from this one.
var published = []string{".", "./page", "../../internal/auditexport", "../../internal/sigverify"}

// targets are the systems the command is built for; the page runs on js/wasm.
var targets = []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64", "js/wasm"}

// nonGoSource are the file endings of the non-Go sources go build compiles or
// links (go help list: SFiles to SysoFiles).
var nonGoSource = []string{".s", ".S", ".sx", ".c", ".cc", ".cxx", ".cpp", ".m", ".h", ".hh", ".hpp", ".hxx", ".f", ".F", ".for", ".f90", ".swig", ".swigcxx", ".syso"}

// passkeyLibrary is the one package outside the standard library that the
// verifier's own code and tests import: sigverify parses and checks passkey
// (WebAuthn) assertions with it.
const passkeyLibrary = "github.com/go-webauthn/webauthn/protocol"

// modules are the only modules outside the standard library the verifier
// reaches, on any target and in its tests. Each is there because
// passkeyLibrary needs it.
var modules = map[string]string{
	"github.com/go-webauthn/webauthn":     "passkeyLibrary itself, and its metadata package, which it imports",
	"github.com/go-webauthn/x":            "the secp256k1 and ASN.1 code of COSE keys, and certificate revocation for metadata (linked, never called)",
	"github.com/fxamacker/cbor/v2":        "decodes the CBOR of authenticator data and COSE public keys",
	"github.com/x448/float16":             "half-precision floats for the CBOR decoder",
	"github.com/google/go-tpm":            "TPM attestation types that passkeyLibrary and its COSE package name",
	"golang.org/x/sys":                    "system calls for go-tpm on Linux and macOS",
	"github.com/go-viper/mapstructure/v2": "decodes attestation and metadata maps in passkeyLibrary",
	"github.com/golang-jwt/jwt/v5":        "metadata statements are signed JWTs",
	"github.com/google/uuid":              "authenticator AAGUIDs",
	"github.com/tinylib/msgp":             "serialisation code generated for passkeyLibrary's types",
	"github.com/philhofer/fwd":            "buffered reading for msgp",
	"golang.org/x/crypto":                 "OCSP parsing for certificate revocation (linked, never called)",
}

type listedPackage struct {
	ImportPath                         string
	Dir                                string
	Standard                           bool
	Module                             *struct{ Path string }
	Imports                            []string
	GoFiles, TestGoFiles, XTestGoFiles []string
	SFiles, CFiles, CXXFiles, MFiles   []string
	HFiles, FFiles, SwigFiles          []string
	SwigCXXFiles, SysoFiles, CgoFiles  []string
	IgnoredOtherFiles                  []string
	Error                              *struct{ Err string }
}

// goList runs go list -json for target and returns its packages in order.
func goList(t *testing.T, target string, args ...string) []listedPackage {
	t.Helper()
	goos, goarch, _ := strings.Cut(target, "/")
	cmd := exec.Command("go", append([]string{"list", "-json"}, args...)...)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %s for %s: %v\n%s", strings.Join(args, " "), target, err, stderr.Bytes())
	}
	var list []listedPackage
	for d := json.NewDecoder(bytes.NewReader(out)); ; {
		var p listedPackage
		if err := d.Decode(&p); errors.Is(err, io.EOF) {
			return list
		} else if err != nil {
			t.Fatal(err)
		}
		if p.Error != nil {
			t.Fatalf("go list for %s: %s: %s", target, p.ImportPath, p.Error.Err)
		}
		list = append(list, p)
	}
}

// own is the verifier's import paths. It fails when a package under the
// verifier's directories is missing from published: it would ship unchecked.
func own(t *testing.T) map[string]bool {
	t.Helper()
	set := map[string]bool{}
	for _, p := range goList(t, "linux/amd64", published...) {
		set[p.ImportPath] = true
	}
	if len(set) != len(published) {
		t.Fatalf("published names %d directories, go list found %d packages", len(published), len(set))
	}
	for _, p := range goList(t, "linux/amd64", "./...", "../../internal/auditexport/...", "../../internal/sigverify/...") {
		if !set[p.ImportPath] {
			t.Errorf("%s is under the verifier's directories but not in published, so nothing checks it", p.ImportPath)
		}
	}
	return set
}

// refused are the standard packages the verifier's own files may not import,
// tests included: they reach the network or start programs (net and all
// below it, crypto/tls, os/exec, plugin), or get past the Go API to the
// operating system (syscall, and unsafe, which go:linkname needs, and cgo).
func refused(imp string) bool {
	switch imp {
	case "net", "crypto/tls", "os/exec", "plugin", "syscall", "syscall/js", "unsafe", "C":
		return true
	}
	return strings.HasPrefix(imp, "net/")
}

// mayImport are the only exceptions to refused, by file. wasm.go is the
// page's checker, built for js/wasm only, and syscall/js is how it hears from
// the page. build.go is the page's builder, a build tool that runs the Go
// compiler; it is not what a person runs to check a file. The tests run the
// go command, the dead-code tool and Node.
var mayImport = map[string]string{
	"page/wasm.go":       "syscall/js",
	"page/build.go":      "os/exec",
	"page/build_test.go": "os/exec",
	"page_test.go":       "os/exec",
	"page_heads_test.go": "os/exec",
	"standalone_test.go": "os/exec",
}

// checkRefusedImports fails on a refused import in any Go file of the
// verifier, whatever its build tags, but for mayImport.
func checkRefusedImports(t *testing.T) {
	used := map[string]bool{}
	for _, dir := range published {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), f, src, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, spec := range parsed.Imports {
				imp, _ := strconv.Unquote(spec.Path.Value)
				if refused(imp) && mayImport[f] != imp {
					t.Errorf("%s imports %s, which the verifier's own code may not use", f, imp)
				} else if refused(imp) {
					used[f] = true
				}
			}
		}
	}
	for f, imp := range mayImport {
		if !used[f] {
			t.Errorf("%s no longer imports %s: remove its exception from mayImport", f, imp)
		}
	}
	// syscall/js only where the build is for js/wasm alone.
	if src, err := os.ReadFile("page/wasm.go"); err != nil || !bytes.HasPrefix(src, []byte("//go:build js && wasm\n")) {
		t.Errorf("page/wasm.go must start with //go:build js && wasm, as it may import syscall/js (%v)", err)
	}
}

// base is a package's import path without the test variants go list adds:
// "p [p.test]", "p_test [p.test]" and the test main "p.test" are all p.
func base(path string) string {
	path, _, _ = strings.Cut(path, " ")
	return strings.TrimSuffix(strings.TrimSuffix(path, ".test"), "_test")
}

// TestImportsStayInsideTheVerifier fails when the command, the page (both its
// builder and its WebAssembly), or any package of the verifier, tests
// included, imports a package that is neither the verifier's own nor the
// standard library's, except passkeyLibrary; or when anything it reaches lies
// outside modules. Every Go file of the verifier must be compiled for at least
// one target, so no build tag can hide a file from the check. No file of the
// verifier may import a refused package but by mayImport.
func TestImportsStayInsideTheVerifier(t *testing.T) {
	checkRefusedImports(t)
	ours, reached, compiled := own(t), map[string]bool{}, map[string]bool{}
	for _, target := range targets {
		list := goList(t, target, append([]string{"-deps", "-test"}, published...)...)
		standard := map[string]bool{}
		for _, p := range list {
			standard[p.ImportPath] = p.Standard
		}
		for _, p := range list {
			switch {
			case p.Standard:
			case ours[base(p.ImportPath)]:
				for _, imp := range p.Imports {
					if !standard[imp] && !ours[base(imp)] && imp != passkeyLibrary {
						t.Errorf("%s: %s imports %s, which is not part of the verifier", target, p.ImportPath, imp)
					}
				}
			case p.Module == nil || modules[p.Module.Path] == "":
				t.Errorf("%s: the verifier reaches %s, outside the modules it may use", target, p.ImportPath)
			default:
				reached[p.Module.Path] = true
			}
		}
		for _, p := range goList(t, target, published...) {
			for _, f := range append(append(append([]string(nil), p.GoFiles...), p.TestGoFiles...), p.XTestGoFiles...) {
				compiled[filepath.Join(p.Dir, f)] = true
			}
			// Non-Go source reaches the system with no import to refuse: an
			// assembly function can make a raw system call. None may exist,
			// for any target (IgnoredOtherFiles holds another target's).
			for _, f := range slices.Concat(p.SFiles, p.CFiles, p.CXXFiles, p.MFiles, p.HFiles, p.FFiles, p.SwigFiles, p.SwigCXXFiles, p.SysoFiles, p.CgoFiles, p.IgnoredOtherFiles) {
				t.Errorf("%s: %s is not Go source; the verifier may hold none", target, filepath.Join(p.Dir, f))
			}
		}
	}
	// go list leaves out a lone C file when cgo is off, so the directories are
	// read too, for every file ending the Go tool builds from other sources.
	for _, dir := range append([]string{"."}, published[2:]...) {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && slices.Contains(nonGoSource, filepath.Ext(path)) {
				t.Errorf("%s is not Go source; the verifier may hold none", path)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for m := range modules {
		if !reached[m] {
			t.Errorf("%s is listed as needed, but no target reaches it", m)
		}
	}
	for _, dir := range published {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			abs, _ := filepath.Abs(f)
			if !compiled[abs] {
				t.Errorf("%s is compiled for no target, so nothing checks what it imports", f)
			}
		}
	}
}

// networkPackages are the standard packages that open connections, resolve
// names, serve, or start other programs (which could do any of that). The
// verifier's programs must not link them but through passkeyLibrary.
var networkPackages = []string{"net", "net/http", "net/http/httputil", "net/http/cgi", "net/http/fcgi", "net/rpc", "net/rpc/jsonrpc", "net/smtp", "crypto/tls", "log/syslog", "os/exec", "plugin"}

// linkedThrough is every package outside the standard library that imports a
// network package in the verifier's programs, over all targets (uuid does not
// on js/wasm, tpmutil does not on Windows). They are all
// passkeyLibrary or below it: net/http for request-bound helpers and for
// fetching authenticator metadata and certificate revocation lists, net for IP
// addresses in decoded fields and for uuid's node ID. The verifier calls none
// of them; TestNoNetworkEntryPointIsReachable proves it.
var linkedThrough = map[string][]string{
	"github.com/go-webauthn/webauthn/protocol": {"net", "net/http"},
	"github.com/go-webauthn/webauthn/metadata": {"net/http"},
	"github.com/go-webauthn/x/revoke":          {"net/http"},
	"github.com/go-viper/mapstructure/v2":      {"net"},
	"github.com/google/go-tpm/tpmutil":         {"net"},
	"github.com/google/uuid":                   {"net"},
}

// programs are what the verifier ships: the command for each system, and the
// page's checker. The page's builder (./page on any other target) is a build
// tool that runs the Go compiler, not part of what a person runs to check.
func programs() map[string]string {
	p := map[string]string{"js/wasm": "./page"}
	for _, target := range targets[:len(targets)-1] {
		p[target] = "."
	}
	return p
}

// TestNetworkPackagesOnlyThroughPasskeyLibrary fails when the command or the
// page links a network package other than through passkeyLibrary, or when
// what passkeyLibrary brings changes from linkedThrough.
func TestNetworkPackagesOnlyThroughPasskeyLibrary(t *testing.T) {
	var mu sync.Mutex
	got := map[string][]string{}
	t.Run("targets", func(t *testing.T) {
		for target, prog := range programs() {
			t.Run(strings.ReplaceAll(target, "/", "-"), func(t *testing.T) {
				t.Parallel()
				list := goList(t, target, "-deps", prog)
				byPath := map[string]listedPackage{}
				for _, p := range list {
					byPath[p.ImportPath] = p
					for _, imp := range p.Imports {
						if !p.Standard && slices.Contains(networkPackages, imp) {
							mu.Lock()
							if !slices.Contains(got[p.ImportPath], imp) {
								got[p.ImportPath] = append(got[p.ImportPath], imp)
							}
							mu.Unlock()
						}
					}
				}
				// Everything the program links without passkeyLibrary.
				main := list[len(list)-1].ImportPath
				seen, queue := map[string]bool{main: true}, []string{main}
				for len(queue) > 0 {
					p := byPath[queue[0]]
					queue = queue[1:]
					if slices.Contains(networkPackages, p.ImportPath) {
						t.Errorf("%s links %s other than through %s", prog, p.ImportPath, passkeyLibrary)
					}
					for _, imp := range p.Imports {
						if !seen[imp] && imp != passkeyLibrary {
							seen[imp] = true
							queue = append(queue, imp)
						}
					}
				}
			})
		}
	})
	for _, imps := range got {
		slices.Sort(imps)
	}
	if !maps.EqualFunc(got, linkedThrough, slices.Equal) {
		t.Errorf("packages outside the standard library that import a network package: %v, want %v", got, linkedThrough)
	}
}

// entryPoints are the functions through which linked code would open a
// connection, resolve a name, listen, or start a program, by package. The
// analysis is the repository's dead-code tool (Rapid Type Analysis), which
// errs towards "reachable": a function it reports unreachable cannot run.
//
// It does count the dialler as reachable: net.Dialer.DialContext, with what
// it calls (net.DialUDP among them, and the socket system calls). That is
// because it treats the methods of the HTTP transport (RoundTrip and the dial
// path under it) as callable through reflection, which nothing linked does;
// the path "go tool deadcode -whylive" prints, through the flag package's
// Usage hook, is only how it gets there. So this guard covers the named
// entry points below, not the lowest-level way out; none of them is
// reachable. A name missing on one system (syscall.ForkExec on Windows) is
// skipped there, but each must be found unreachable on some system.
var entryPoints = map[string][]string{
	"net": {"Dial", "DialTimeout", "Dialer.Dial", "DialTCP", "DialIP", "DialUnix",
		"Listen", "ListenPacket", "ListenConfig.Listen", "ListenConfig.ListenPacket", "ListenTCP", "ListenUDP", "ListenUnix",
		"LookupHost", "LookupIP", "LookupAddr", "LookupCNAME", "LookupMX", "LookupNS", "LookupTXT", "LookupSRV", "LookupPort",
		"Resolver.LookupHost", "Resolver.LookupIP", "Resolver.LookupIPAddr", "Resolver.LookupNetIP", "Resolver.LookupAddr"},
	"net/http": {"Get", "Head", "Post", "PostForm", "Client.Do", "Client.Get", "Client.Head", "Client.Post", "Client.PostForm",
		"ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS", "Server.ListenAndServe", "Server.ListenAndServeTLS", "Server.Serve", "Server.ServeTLS"},
	"crypto/tls":                      {"Dial", "DialWithDialer", "Dialer.Dial", "Listen"},
	"os":                              {"StartProcess"},
	"syscall":                         {"Exec", "ForkExec", "StartProcess"},
	"github.com/go-webauthn/x/revoke": {"VerifyCertificate"},
}

// TestNoNetworkEntryPointIsReachable fails when any entry point of a linked
// package can be reached from the command or the page's checker.
func TestNoNetworkEntryPointIsReachable(t *testing.T) {
	out, err := exec.Command("go", "tool", "-n", "deadcode").Output()
	if err != nil {
		t.Fatalf("finding the dead-code tool: %v", err)
	}
	tool := strings.TrimSpace(string(out))
	filter := "^(" + strings.Join(slices.Sorted(maps.Keys(entryPoints)), "|") + ")$"
	var mu sync.Mutex
	found := map[string]bool{}
	t.Run("targets", func(t *testing.T) {
		for target, prog := range programs() {
			t.Run(strings.ReplaceAll(target, "/", "-"), func(t *testing.T) {
				t.Parallel()
				linked := map[string]bool{}
				for _, p := range goList(t, target, "-deps", prog) {
					linked[p.ImportPath] = true
				}
				goos, goarch, _ := strings.Cut(target, "/")
				// Built for this machine, it analyses the program for target.
				deadcode := func(args ...string) ([]byte, error) {
					cmd := exec.Command(tool, args...)
					cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
					return cmd.CombinedOutput()
				}
				out, err := deadcode("-json", "-filter", filter, prog)
				if err != nil {
					t.Fatalf("deadcode: %v\n%s", err, out)
				}
				var report []struct {
					Path  string
					Funcs []struct{ Name string }
				}
				if err := json.Unmarshal(out, &report); err != nil {
					t.Fatal(err)
				}
				dead := map[string]bool{}
				for _, p := range report {
					for _, f := range p.Funcs {
						dead[p.Path+"."+f.Name] = true
					}
				}
				for pkg, funcs := range entryPoints {
					if !linked[pkg] {
						continue
					}
					for _, f := range funcs {
						name := pkg + "." + f
						if dead[name] {
							mu.Lock()
							found[name] = true
							mu.Unlock()
							continue
						}
						if why, _ := deadcode("-whylive="+name, prog); !strings.Contains(string(why), "not found in program") {
							t.Errorf("%s: %s is reachable:\n%s", target, name, why)
						}
					}
				}
			})
		}
	})
	for pkg, funcs := range entryPoints {
		for _, f := range funcs {
			if !found[pkg+"."+f] {
				t.Errorf("%s.%s was found unreachable on no system: misspelt, or gone from Go", pkg, f)
			}
		}
	}
}
