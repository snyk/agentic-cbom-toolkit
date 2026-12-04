//go:build !cgo_openssl

package main

func opensslInfo() map[string]any { return nil }
