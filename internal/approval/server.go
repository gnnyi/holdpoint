package approval

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"
)

//go:embed page.html
var page []byte

//go:embed page.js
var script []byte

const tokenHeader = "X-Holdpoint-Token"

// Server is the local approval page.
type Server struct {
	URL  string
	http *http.Server
}

// Serve starts the page. It only listens on loopback addresses.
func Serve(addr string, b *Broker) (*Server, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("approval address must be a loopback IP such as 127.0.0.1:0, got %q", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(raw)
	srv := &http.Server{
		Handler:           handler(b, token, ln.Addr().String()),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go srv.Serve(ln)
	// The token sits in the URL fragment, which browsers never send to a server
	// or put in a Referer header.
	return &Server{URL: "http://" + ln.Addr().String() + "/#" + token, http: srv}, nil
}

func (s *Server) Close() error { return s.http.Close() }

func handler(b *Broker, token, host string) http.Handler {
	mux := http.NewServeMux()
	static := func(kind string, body []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", kind)
			w.Write(body)
		}
	}
	mux.HandleFunc("GET /{$}", static("text/html; charset=utf-8", page))
	mux.HandleFunc("GET /page.js", static("text/javascript; charset=utf-8", script))
	mux.HandleFunc("GET /api/pending", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"now": time.Now(), "pending": b.Pending()})
	})
	mux.HandleFunc("POST /api/resolve", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID      string `json:"id"`
			Approve *bool  `json:"approve"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil || in.Approve == nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := b.Resolve(in.ID, *in.Approve); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		// A web page that rebinds its own domain to 127.0.0.1 still sends that
		// domain as Host.
		if r.Host != host {
			http.Error(w, "unexpected host", http.StatusForbidden)
			return
		}
		// The custom header also stops cross-site requests: browsers must ask
		// permission before sending it, and nothing here grants it.
		if len(r.URL.Path) > 4 && r.URL.Path[:5] == "/api/" &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get(tokenHeader)), []byte(token)) != 1 {
			http.Error(w, "missing or wrong token", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
