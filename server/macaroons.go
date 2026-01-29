package server

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"gopkg.in/macaroon.v2"
)

// MacaroonService creates and verifies macaroons using a shared root key.
type MacaroonService struct {
	rootKey []byte
}

// NewMacaroonService returns a service that uses the given root key for signing.
func NewMacaroonService(rootKey []byte) *MacaroonService {
	return &MacaroonService{rootKey: rootKey}
}

// IssueParams configures optional first-party caveats when issuing a macaroon.
type IssueParams struct {
	User   string
	Expiry time.Time
}

// Issue creates a root macaroon with the given location and optional caveats,
// then returns its base64-encoded representation.
func (s *MacaroonService) Issue(location, id string, params *IssueParams) (string, error) {
	m, err := macaroon.New(s.rootKey, []byte(id), location, macaroon.V1)
	if err != nil {
		return "", fmt.Errorf("create macaroon: %w", err)
	}

	if params != nil {
		if params.User != "" {
			if err := m.AddFirstPartyCaveat([]byte("user=" + params.User)); err != nil {
				return "", fmt.Errorf("add user caveat: %w", err)
			}
		}
		if !params.Expiry.IsZero() {
			expiryStr := strconv.FormatInt(params.Expiry.Unix(), 10)
			if err := m.AddFirstPartyCaveat([]byte("expires=" + expiryStr)); err != nil {
				return "", fmt.Errorf("add expiry caveat: %w", err)
			}
		}
	}

	data, err := m.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("marshal macaroon: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

// AuthInfo holds parsed first-party caveat data after verification.
type AuthInfo struct {
	User string
}

// Verify parses the base64 macaroon (and optional discharges), verifies the
// signature and first-party caveats, and returns the parsed auth info.
func (s *MacaroonService) Verify(token string, discharges []*macaroon.Macaroon) (*AuthInfo, error) {
	data, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, fmt.Errorf("decode macaroon: %w", err)
	}

	var m macaroon.Macaroon
	if err := m.UnmarshalBinary(data); err != nil {
		return nil, fmt.Errorf("unmarshal macaroon: %w", err)
	}

	info := &AuthInfo{}
	check := func(caveat string) error {
		return parseAndValidateCaveat(caveat, info)
	}

	if err := m.Verify(s.rootKey, check, discharges); err != nil {
		return nil, fmt.Errorf("verify macaroon: %w", err)
	}
	return info, nil
}

func parseAndValidateCaveat(caveat string, info *AuthInfo) error {
	parts := strings.SplitN(caveat, "=", 2)
	if len(parts) != 2 {
		return fmt.Errorf("invalid caveat format: %q", caveat)
	}
	key, value := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])

	switch key {
	case "user":
		info.User = value
		return nil
	case "expires":
		expiry, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid expires caveat: %w", err)
		}
		if time.Now().Unix() > expiry {
			return fmt.Errorf("macaroon expired at %d", expiry)
		}
		return nil
	default:
		return nil
	}
}
