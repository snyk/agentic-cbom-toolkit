// Runtime probe for the Go ground-truth cases. Runs INSIDE the container under
// test: it exercises crypto for real (TLS handshake over loopback, ECDSA, AES-GCM,
// SHA-256, and optionally OpenSSL through cgo), then reads /proc/self/maps to see
// which crypto-bearing files the process actually mapped. Prints one JSON line.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
)

//go:embed test_cert.pem
var certPEM []byte

//go:embed test_key.pem
var keyPEM []byte

var cryptoRE = regexp.MustCompile(`/lib(ssl|crypto|sodium|gnutls|gcrypt|nettle|hogweed|mbedcrypto|wolfssl)[^/]*\.so`)

func mappedCrypto() []string {
	data, _ := os.ReadFile("/proc/self/maps")
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) >= 6 && strings.HasPrefix(f[5], "/") && cryptoRE.MatchString(f[5]) {
			if p, err := filepath.EvalSymlinks(f[5]); err == nil {
				seen[p] = true
			} else {
				seen[f[5]] = true
			}
		}
	}
	out := []string{}
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func tlsLoopback() map[string]any {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	var offered []string
	var sigs []string
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			for _, c := range h.SupportedCurves {
				offered = append(offered, c.String())
			}
			for _, s := range h.SignatureSchemes {
				sigs = append(sigs, s.String())
			}
			return nil, nil
		}})
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 16)
		n, _ := c.Read(buf)
		c.Write(buf[:n])
	}()
	// relay in front of the server that records the first TLS record in each direction (ClientHello, ServerHello);
	// Go 1.24 has no ConnectionState.CurveID, and the key shares sent are not visible through the API.
	var chello, sh []byte
	rl, _ := net.Listen("tcp", "127.0.0.1:0")
	defer rl.Close()
	go func() {
		a, err := rl.Accept()
		if err != nil {
			return
		}
		b, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return
		}
		chello = readRecord(a)
		b.Write(chello)
		sh = readRecord(b)
		a.Write(sh)
		go io.Copy(a, b)
		io.Copy(b, a)
	}()
	c, err := tls.Dial("tcp", rl.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "localhost"})
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer c.Close()
	c.Write([]byte("ping"))
	buf := make([]byte, 16)
	n, _ := c.Read(buf)
	st := c.ConnectionState()
	return map[string]any{
		"groups_offered":     offered,
		"sigalgs_offered":    sigs,
		"group_negotiated":   serverGroup(sh),
		"key_shares_offered": keyShares(chello),
		"echo_ok":            string(buf[:n]) == "ping",
		"version":            tls.VersionName(st.Version),
		"cipher":             tls.CipherSuiteName(st.CipherSuite),
	}
}

var groupNames = map[uint16]string{0x17: "secp256r1", 0x18: "secp384r1", 0x19: "secp521r1", 0x1d: "x25519",
	0x6399: "X25519Kyber768Draft00", 0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x0201: "MLKEM768"}

func groupName(v uint16) string {
	if n, ok := groupNames[v]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", v)
}

func readRecord(c net.Conn) []byte {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for len(buf) < 5 || len(buf) < 5+int(binary.BigEndian.Uint16(buf[3:5])) {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return buf
}

// extension returns the body of TLS extension typ in a handshake record holding a Client/ServerHello.
func extension(rec []byte, server bool, typ uint16) []byte {
	if len(rec) < 44 {
		return nil
	}
	h := rec[5:]
	i := 4 + 2 + 32
	i += 1 + int(h[i])
	if server {
		i += 3
	} else {
		i += 2 + int(binary.BigEndian.Uint16(h[i:]))
		i += 1 + int(h[i])
	}
	end := i + 2 + int(binary.BigEndian.Uint16(h[i:]))
	for i += 2; i+4 <= end; {
		t, l := binary.BigEndian.Uint16(h[i:]), int(binary.BigEndian.Uint16(h[i+2:]))
		if t == typ {
			return h[i+4 : i+4+l]
		}
		i += 4 + l
	}
	return nil
}

func keyShares(rec []byte) []string {
	out := []string{}
	ks := extension(rec, false, 51)
	for i := 2; len(ks) > 2 && i < 2+int(binary.BigEndian.Uint16(ks)); {
		out = append(out, groupName(binary.BigEndian.Uint16(ks[i:])))
		i += 4 + int(binary.BigEndian.Uint16(ks[i+2:]))
	}
	return out
}

func serverGroup(rec []byte) string {
	if ks := extension(rec, true, 51); len(ks) >= 2 {
		return groupName(binary.BigEndian.Uint16(ks))
	}
	return ""
}

func goCrypto() map[string]any {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	d := sha256.Sum256([]byte("ground-truth"))
	sig, _ := ecdsa.SignASN1(rand.Reader, k, d[:])
	ok := ecdsa.VerifyASN1(&k.PublicKey, d[:], sig)
	blk, _ := aes.NewCipher(make([]byte, 32))
	gcm, _ := cipher.NewGCM(blk)
	nonce := make([]byte, gcm.NonceSize())
	pt, _ := gcm.Open(nil, nonce, gcm.Seal(nil, nonce, []byte("x"), nil), nil)
	return map[string]any{
		"sha256":       fmt.Sprintf("%x", d),
		"ecdsa_ok":     ok,
		"aes_gcm_ok":   string(pt) == "x",
		"tls_loopback": tlsLoopback(),
	}
}

func main() {
	bi, _ := debug.ReadBuildInfo()
	settings := map[string]string{}
	for _, s := range bi.Settings {
		settings[s.Key] = s.Value
	}
	out := map[string]any{
		"go": map[string]any{
			"runtime_version": runtime.Version(),
			"build_goversion": bi.GoVersion,
			"cgo_enabled":     settings["CGO_ENABLED"],
			"tags":            settings["-tags"],
			"goexperiment":    settings["GOEXPERIMENT"],
		},
		"env": map[string]string{},
	}
	for _, k := range []string{"LD_LIBRARY_PATH", "OPENSSL_CONF"} {
		if v, ok := os.LookupEnv(k); ok {
			out["env"].(map[string]string)[k] = v
		}
	}
	g := goCrypto()
	out["go_crypto"] = g
	out["tls_loopback"] = g["tls_loopback"]
	if info := opensslInfo(); info != nil {
		out["cgo_openssl"] = info
	}
	out["mapped"] = mappedCrypto()
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	_ = net.IPv4len
}
