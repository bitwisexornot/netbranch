// extractor.go|shared/auth/jwt/extractor.go|rev 4.3.0

package jwt

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/bitwisexornot/netbranch/shared/auth"
)

// extract runs only after signature verification. It deliberately leaves
// AccountId, UserId, invitation and local privilege fields unset.
func extract(token *jwt.Token, issuer, audience string, now time.Time) (auth.UserAuth, error) {
	if token == nil || !token.Valid {
		return auth.UserAuth{}, ErrToken
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return auth.UserAuth{}, ErrToken
	}
	var stopDigest, peerDigest string
	for key, value := range claims {
		switch key {
		case "iat", "exp", "groups", "auth_time", "previous_jti":
		case "peer_sha256":
			val, ok := value.(string)
			if !ok || audience != CLIAudience || !ValidPeerSHA256(val) {
				return auth.UserAuth{}, ErrToken
			}
			peerDigest = val
		case "mcp_stop_sha256":
			val, ok := value.(string)
			if !ok || audience != DashboardAudience || len(val) != 64 || val == strings.Repeat("0", 64) || strings.ToLower(val) != val {
				return auth.UserAuth{}, ErrToken
			}
			if _, err := hex.DecodeString(val); err != nil {
				return auth.UserAuth{}, ErrToken
			}
			stopDigest = val
		case "iss", "sub", "aud", "jti", "preferred_username", "name", "email":
			s, ok := value.(string)
			if !ok || (key != "email" && s == "") || strings.ContainsRune(s, 0) {
				return auth.UserAuth{}, ErrToken
			}
		default:
			return auth.UserAuth{}, ErrToken
		}
	}
	sub, _ := claims["sub"].(string)
	jti, _ := claims["jti"].(string)
	preferred, _ := claims["preferred_username"].(string)
	if audience == CLIAudience && peerDigest == "" || claims["iss"] != issuer || claims["aud"] != audience || preferred == "" ||
		!validUUID(sub) || !validUUID(jti) {
		return auth.UserAuth{}, ErrToken
	}
	iat, iatOK := seconds(claims["iat"])
	exp, expOK := seconds(claims["exp"])
	if !iatOK || !expOK || iat > now.Unix() || exp <= now.Unix() || exp-iat < 15 || exp-iat > MaxPeerLeaseSeconds {
		return auth.UserAuth{}, ErrToken
	}
	var authenticated time.Time
	previous, hasPrevious := claims["previous_jti"]
	predecessor, ok := previous.(string)
	if hasPrevious && (!ok || !validUUID(predecessor) || predecessor == jti) {
		return auth.UserAuth{}, ErrToken
	}
	if _, hasAnchor := claims["auth_time"]; hasPrevious != hasAnchor {
		return auth.UserAuth{}, ErrToken
	}
	if raw, provided := claims["auth_time"]; provided {
		anchor, valid := seconds(raw)
		if !valid || audience != CLIAudience || anchor > iat || exp-anchor > MaxPeerLeaseSeconds {
			return auth.UserAuth{}, ErrToken
		}
		authenticated = time.Unix(anchor, 0).UTC()
	}
	values, ok := claims["groups"].([]any)
	if !ok || len(values) > 64 {
		return auth.UserAuth{}, ErrToken
	}
	groups := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		g, ok := value.(string)
		if !ok || g == "" || strings.ContainsRune(g, 0) || seen[g] {
			return auth.UserAuth{}, ErrToken
		}
		seen[g] = true
		groups = append(groups, g)
	}
	name, _ := claims["name"].(string)
	email, _ := claims["email"].(string)
	return auth.UserAuth{
		Issuer: issuer, Subject: sub, Audience: audience, TokenID: jti, MCPStopSHA256: stopDigest, PeerSHA256: peerDigest,
		PreviousTokenID: predecessor, AuthenticatedAt: authenticated, IssuedAt: time.Unix(iat, 0).UTC(), ExpiresAt: time.Unix(exp, 0).UTC(),
		PreferredName: preferred, Groups: groups, Name: name, Email: email,
	}, nil
}

func validUUID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id != uuid.Nil && id.String() == s
}

func seconds(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := number.Int64()
	return n, err == nil && n > 0
}
