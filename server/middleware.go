package server

import (
	"context"
	"net/http"
	"strings"
)

type contextKey int

const authInfoKey contextKey = iota

// AuthInfoFromContext returns the AuthInfo set by RequireMacaroon, or nil.
func AuthInfoFromContext(ctx context.Context) *AuthInfo {
	info, _ := ctx.Value(authInfoKey).(*AuthInfo)
	return info
}

// RequireMacaroon returns middleware that verifies the request carries a valid
// macaroon in the Authorization header (Bearer <base64> or Macaroon <base64>)
// and sets the parsed AuthInfo on the request context.
func RequireMacaroon(svc *MacaroonService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := extractMacaroonToken(r)
			if token == "" {
				http.Error(w, `missing Authorization header (use "Macaroon <token>" or "Bearer <token>")`, http.StatusUnauthorized)
				return
			}

			info, err := svc.Verify(token, nil)
			if err != nil {
				http.Error(w, "invalid or expired macaroon: "+err.Error(), http.StatusUnauthorized)
				return
			}

			ctx := context.WithValue(r.Context(), authInfoKey, info)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func extractMacaroonToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return ""
	}
	parts := strings.SplitN(auth, " ", 2)
	if len(parts) != 2 {
		return ""
	}
	scheme, token := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	if strings.EqualFold(scheme, "Macaroon") || strings.EqualFold(scheme, "Bearer") {
		return token
	}
	return ""
}
