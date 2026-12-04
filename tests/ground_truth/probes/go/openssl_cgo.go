//go:build cgo_openssl

package main

/*
#cgo LDFLAGS: -lcrypto
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <string.h>

static const char *rt_version(void) { return OpenSSL_version(OPENSSL_VERSION); }
static unsigned long rt_num(void) { return OpenSSL_version_num(); }
static unsigned long ct_num(void) { return OPENSSL_VERSION_NUMBER; }
static int sha256_hex(const char *in, unsigned char *out) {
	unsigned int n = 0;
	return EVP_Digest(in, strlen(in), out, &n, EVP_sha256(), NULL) == 1 ? (int)n : -1;
}
*/
import "C"

import "fmt"

// opensslInfo calls into the system OpenSSL through cgo, so the C library is
// really loaded and used (not just linked).
func opensslInfo() map[string]any {
	var md [32]byte
	n := C.sha256_hex(C.CString("ground-truth"), (*C.uchar)(&md[0]))
	return map[string]any{
		"runtime_version":       C.GoString(C.rt_version()),
		"runtime_version_num":   fmt.Sprintf("0x%x", uint64(C.rt_num())),
		"compile_time_num":      fmt.Sprintf("0x%x", uint64(C.ct_num())),
		"sha256_via_openssl":    fmt.Sprintf("%x", md[:]),
		"sha256_len":            int(n),
	}
}
