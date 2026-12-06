package proxy

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/apperr"
)

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	authority := strings.TrimSpace(r.Host)
	if authority == "" {
		authority = strings.TrimSpace(r.URL.Host)
	}
	if authority == "" {
		writeProxyError(w, http.StatusBadRequest, "INVALID_CONNECT_HOST", "CONNECT authority is required")
		return
	}
	if !strings.Contains(authority, ":") {
		authority += ":443"
	}
	if !p.enforceGuardrails(w, authority) {
		return
	}
	hostOnly, _, err := net.SplitHostPort(authority)
	if err != nil || strings.TrimSpace(hostOnly) == "" {
		writeProxyError(w, http.StatusBadRequest, "INVALID_CONNECT_HOST", "malformed CONNECT authority")
		return
	}
	if err := p.checkHostIPs(r.Context(), hostOnly); err != nil {
		writeProxyError(w, http.StatusForbidden, "SSRF_BLOCKED", err.Error())
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		writeProxyError(w, http.StatusInternalServerError, apperr.CodeInternalError, "response writer does not support hijacking")
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = clientConn.Close() }()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	rawBR := bufio.NewReaderSize(clientConn, 32*1024)
	_ = clientConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	first, err := rawBR.Peek(1)
	if err != nil {
		return
	}

	scheme := "http"
	var wireConn net.Conn = clientConn
	br := rawBR

	// 0x16 = TLS Handshake record; anything else is plain HTTP over CONNECT (e.g. chained MITM proxies like ARTEX :8788).
	if first[0] == 0x16 {
		leafCert, certErr := p.leafCertForHost(hostOnly)
		if certErr != nil {
			return
		}
		tlsConn := tls.Server(&peekedConn{Conn: clientConn, r: rawBR}, &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{*leafCert},
		})
		if hsErr := tlsConn.HandshakeContext(r.Context()); hsErr != nil {
			return
		}
		defer func() { _ = tlsConn.Close() }()
		scheme = "https"
		wireConn = tlsConn
		br = bufio.NewReaderSize(tlsConn, 32*1024)
	}

	_ = wireConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	innerReq, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer func() { _ = innerReq.Body.Close() }()

	if innerReq.URL.Host != "" && !sameAuthorityHost(innerReq.URL.Host, authority) {
		writeConnError(wireConn, http.StatusForbidden, "SCOPE_BLOCKED", ErrScopeBlocked.Error())
		return
	}
	targetHost := authority
	if innerReq.Host != "" && !sameAuthorityHost(innerReq.Host, authority) {
		writeConnError(wireConn, http.StatusForbidden, "SCOPE_BLOCKED", ErrScopeBlocked.Error())
		return
	}
	if !p.isHostInScope(targetHost) {
		writeConnError(wireConn, http.StatusForbidden, "SCOPE_BLOCKED", ErrScopeBlocked.Error())
		return
	}
	ex, resp, bodyBytes, rtErr := p.roundTripAndCapture(r.Context(), innerReq, scheme, targetHost)
	if rtErr != nil {
		status := p.mapUpstreamErrStatus(rtErr)
		code := "UPSTREAM_ERROR"
		if status == http.StatusForbidden {
			code = "SSRF_BLOCKED"
		}
		writeConnError(wireConn, status, code, rtErr.Error())
		return
	}
	resp.Header.Set(captureHeaderName, ex.CaptureID)
	resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	resp.ContentLength = int64(len(bodyBytes))
	resp.TransferEncoding = nil
	resp.Close = true
	_ = resp.Write(wireConn)
}

func (p *Proxy) leafCertForHost(host string) (*tls.Certificate, error) {
	clean := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if cached, ok := p.certCache.Get(clean); ok && cached != nil {
		return cached, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, err
	}
	now := p.nowFn().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: clean},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(clean); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{clean}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{
		Certificate: [][]byte{der, p.caCert.Raw},
		PrivateKey:  key,
	}
	p.certCache.Set(clean, cert)
	return cert, nil
}

func generateEphemeralCA(now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Local Wire Witness CA"},
		NotBefore:             now.UTC().Add(-5 * time.Minute),
		NotAfter:              now.UTC().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, key, pemBytes, nil
}

func sameAuthorityHost(a, b string) bool {
	na := normalizeHTTPSAuthority(a)
	nb := normalizeHTTPSAuthority(b)
	return na != "" && na == nb
}

func normalizeHTTPSAuthority(hostPort string) string {
	clean := strings.ToLower(strings.TrimSpace(hostPort))
	if clean == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(clean); err == nil {
		return net.JoinHostPort(strings.Trim(h, "[]"), p)
	}
	return net.JoinHostPort(strings.Trim(clean, "[]"), "443")
}
