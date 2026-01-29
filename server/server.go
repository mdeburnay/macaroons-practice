package server

import (
	"net/http"
)

// Server is the HTTP server that issues and verifies macaroons.
type Server struct {
	http.Server
	macaroon *MacaroonService
}

// New creates an HTTP server that uses the given root key for macaroons.
func New(addr string, rootKey []byte) *Server {
	svc := NewMacaroonService(rootKey)
	mux := http.NewServeMux()

	s := &Server{
		Server: http.Server{
			Addr:    addr,
			Handler: mux,
		},
		macaroon: svc,
	}

	mux.HandleFunc("GET /auth/issue", s.HandleIssue)
	mux.HandleFunc("POST /auth/issue", s.HandleIssue)
	mux.Handle("GET /api/protected", RequireMacaroon(svc)(http.HandlerFunc(s.HandleProtected)))

	return s
}
