package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"net/http"
)

// Webhook signatures to partners (keys valid 5 years)
func signWebhook(body []byte) ([]byte, error) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	h := sha256.Sum256(body)
	return ecdsa.SignASN1(rand.Reader, k, h[:])
}

// Session key agreement with card terminals
func terminalKey(peer *ecdh.PublicKey) ([]byte, error) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	return k.ECDH(peer)
}

func main() {
	srv := &http.Server{Addr: ":8443", TLSConfig: &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}}
	srv.ListenAndServeTLS("cert.pem", "key.pem")
}
