//go:build brotli

package main

// Brotli decoding for content analysis. Built only with "-tags brotli"
// (the Dockerfile adds github.com/andybalholm/brotli, MIT license).

import (
	"io"

	"github.com/andybalholm/brotli"
)

func init() {
	brotliReader = func(r io.Reader) io.Reader { return brotli.NewReader(r) }
}
