package server

import (
	"encoding/json"
	"net/http"
	"time"
)

// IssueRequest optionally specifies caveats when requesting a macaroon.
type IssueRequest struct {
	User   string `json:"user"`
	Expiry string `json:"expiry,omitempty"` // RFC3339 or duration like "1h"
}

// IssueResponse returns the issued macaroon in base64.
type IssueResponse struct {
	Macaroon string `json:"macaroon"`
}

// HandleIssue issues a root macaroon. Query params: user, expiry (e.g. "1h").
// POST body can override with JSON: {"user": "alice", "expiry": "1h"}.
func (s *Server) HandleIssue(w http.ResponseWriter, r *http.Request) {
	params := &IssueParams{}

	if r.Method == http.MethodPost && r.Header.Get("Content-Type") == "application/json" {
		var req IssueRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil {
			params.User = req.User
			if req.Expiry != "" {
				if d, err := time.ParseDuration(req.Expiry); err == nil {
					params.Expiry = time.Now().Add(d)
				} else if t, err := time.Parse(time.RFC3339, req.Expiry); err == nil {
					params.Expiry = t
				}
			}
		}
	}

	if params.User == "" {
		params.User = r.URL.Query().Get("user")
	}
	if params.User == "" {
		params.User = "anonymous"
	}
	if params.Expiry.IsZero() {
		if exp := r.URL.Query().Get("expiry"); exp != "" {
			if d, err := time.ParseDuration(exp); err == nil {
				params.Expiry = time.Now().Add(d)
			}
		}
	}

	location := "http://" + r.Host
	id := "token-" + time.Now().Format("20060102150405")
	token, err := s.macaroon.Issue(location, id, params)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(IssueResponse{Macaroon: token})
}

// HandleProtected returns a message for authenticated requests (macaroon required).
func (s *Server) HandleProtected(w http.ResponseWriter, r *http.Request) {
	info := AuthInfoFromContext(r.Context())
	if info == nil {
		http.Error(w, "no auth info", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": "you're in",
		"user":    info.User,
	})
}
