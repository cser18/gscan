package scanner

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"gscan/internal/fingerprint"
)

type Result struct {
	Target       string
	StatusCode   int
	Title        string
	Server       string
	Technologies []string
	Error        error
}

type Engine struct {
	client       *http.Client
	fingerprints []fingerprint.Fingerprint
}

func NewEngine(fps []fingerprint.Fingerprint, timeoutSeconds int) *Engine {
	if timeoutSeconds <= 0 {
		timeoutSeconds = 8
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return &Engine{
		client:       &http.Client{Timeout: time.Duration(timeoutSeconds) * time.Second, Transport: tr},
		fingerprints: fps,
	}
}

func (e *Engine) Scan(target string) Result {
	res := Result{Target: target}
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		res.Error = err
		return res
	}
	req.Header.Set("User-Agent", "gscan/0.2")

	httpRes, err := e.client.Do(req)
	if err != nil {
		res.Error = err
		return res
	}
	defer httpRes.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(httpRes.Body, 2<<20))
	if err != nil {
		res.Error = err
		return res
	}
	body := string(bodyBytes)

	res.StatusCode = httpRes.StatusCode
	res.Server = httpRes.Header.Get("Server")
	res.Title = extractTitle(body)

	u, _ := url.Parse(target)
	ctx := fingerprint.Context{
		Header:      flattenHeader(httpRes.Header),
		Body:        body,
		Server:      res.Server,
		Title:       res.Title,
		Cert:        certText(httpRes),
		Port:        inferPort(u),
		Protocol:    strings.ToLower(u.Scheme),
		Paths:       []string{u.Path},
		BodyHash:    mmh3Hash(bodyBytes),
		IconHash:    e.fetchIconHash(u),
		Status:      res.StatusCode,
		ContentType: httpRes.Header.Get("Content-Type"),
	}
	res.Technologies = e.detect(ctx)
	return res
}

func (e *Engine) detect(ctx fingerprint.Context) []string {
	found := make([]string, 0)
	for _, fp := range e.fingerprints {
		for _, rule := range fp.Rules {
			if rule.Match(ctx) {
				found = append(found, fp.Name)
				break
			}
		}
	}
	sort.Strings(found)
	return found
}

func extractTitle(body string) string {
	re := regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	m := re.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	title := strings.TrimSpace(m[1])
	title = strings.Join(strings.Fields(title), " ")
	return title
}

func (r Result) String() string {
	if r.Error != nil {
		return fmt.Sprintf("%s error=%v", r.Target, r.Error)
	}
	return fmt.Sprintf("%s status=%d title=%q tech=%v", r.Target, r.StatusCode, r.Title, r.Technologies)
}

func flattenHeader(h http.Header) string {
	var b strings.Builder
	for k, vals := range h {
		for _, v := range vals {
			b.WriteString(k)
			b.WriteByte(':')
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func certText(resp *http.Response) string {
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return ""
	}
	cert := resp.TLS.PeerCertificates[0]
	all := append([]string{cert.Subject.CommonName}, cert.DNSNames...)
	return strings.Join(all, " ")
}

func inferPort(u *url.URL) int {
	if u == nil {
		return 0
	}
	if p := u.Port(); p != "" {
		var n int
		fmt.Sscanf(p, "%d", &n)
		return n
	}
	if strings.EqualFold(u.Scheme, "https") {
		return 443
	}
	if strings.EqualFold(u.Scheme, "http") {
		return 80
	}
	return 0
}

func mmh3Hash(data []byte) string {
	v := murmur3Sum32(data)
	return fmt.Sprintf("%d", int32(v))
}

func murmur3Sum32(data []byte) uint32 {
	const (
		c1 uint32 = 0xcc9e2d51
		c2 uint32 = 0x1b873593
	)
	var h uint32
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k := uint32(data[i*4]) | uint32(data[i*4+1])<<8 | uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
		h = (h << 13) | (h >> 19)
		h = h*5 + 0xe6546b64
	}
	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2
		h ^= k1
	}
	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}

func (e *Engine) fetchIconHash(u *url.URL) string {
	if u == nil || u.Host == "" {
		return ""
	}
	iconURL := *u
	iconURL.Path = "/favicon.ico"
	iconURL.RawQuery = ""
	iconURL.Fragment = ""

	req, err := http.NewRequest(http.MethodGet, iconURL.String(), nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "gscan/0.2")
	resp, err := e.client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil || len(data) == 0 {
		return ""
	}
	return mmh3Hash(data)
}
