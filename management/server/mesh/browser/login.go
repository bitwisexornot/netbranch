// login.go|management/server/mesh/browser/login.go|rev 4.1.0

package browser

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/url"
	"time"
)

const (
	Join          = "network.join"
	Read          = "network.read"
	Manage        = "network.manage"
	CookieName    = "__Host-nb-session"
	LoginLifetime = 30 * time.Minute
	MaxMFAAge     = time.Hour
)

func validScope(scope string) bool { return scope == Join || scope == Read || scope == Manage }

// NewCookie generates a browser binding. Issue a fresh value on successful
// login. Store only a digest of the value in the server-side session table.
func NewCookie() *http.Cookie {
	return &http.Cookie{Name: CookieName, Value: random(), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

type Login struct {
	Scope string
	// ContinuationID references server-owned join or admin state, never a URL.
	ContinuationID string
	// Step-up requires the same subject, a management scope and recent MFA.
	StepUp          bool
	ExpectedSubject string
}

// Pending belongs in a restricted store. Do not send it to the browser.
type Pending struct {
	Login
	StateDigest, BindingDigest                    [32]byte
	ClientID, OrganizationID, Issuer, RedirectURI string
	Verifier                                      string
	Expires                                       time.Time
}

// PendingStore is the required transactional storage boundary. Save inserts
// a unique state digest. Take must atomically delete and return only a matching
// unexpired row. Never resurrect a row after a failed or lost token response.
type PendingStore interface {
	Save(context.Context, Pending) error
	Take(ctx context.Context, state, binding [32]byte, now time.Time) (Pending, error)
}

func digest(value string) [32]byte { return sha256.Sum256([]byte(value)) }

func validLogin(next Login) bool {
	return validScope(next.Scope) && uuidPattern.MatchString(next.ContinuationID) &&
		(!next.StepUp || (next.Scope == Manage && validOpaque(next.ExpectedSubject))) &&
		(next.ExpectedSubject == "" || validOpaque(next.ExpectedSubject))
}

// StartLogin returns only an authorization URL for top-level navigation.
// Use the most recent enabled Connection from the registered issuer.
func (c *Client) StartLogin(ctx context.Context, db PendingStore, conn Connection, binding string, next Login) (string, error) {
	if _, err := c.checkConnection(conn, true); err != nil || !conn.Enabled {
		return "", ErrInactive
	}
	if db == nil || !validRandom(binding) || !validLogin(next) {
		return "", ErrInvalid
	}
	verifier, state := random(), random()
	pending := Pending{Login: next, StateDigest: digest(state), BindingDigest: digest(binding),
		ClientID: c.credentials.ClientID, OrganizationID: conn.OrganizationID, Issuer: c.issuer,
		RedirectURI: c.origin + CallbackPath, Verifier: verifier, Expires: c.now().Add(LoginLifetime)}
	if err := db.Save(ctx, pending); err != nil {
		return "", ErrRemote
	}
	challenge := digest(verifier)
	q := url.Values{"response_type": {"code"}, "client_id": {pending.ClientID}, "redirect_uri": {pending.RedirectURI},
		"scope": {next.Scope}, "state": {state}, "code_challenge": {encoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"}}
	if next.StepUp {
		q.Set("nb_step_up", "1")
	}
	return c.issuer + prefix + "/authorize?" + q.Encode(), nil
}

type Grant struct {
	// Restricted server-side value. Never expose to scripts, endpoints or logs.
	AccessToken    string `json:"-"`
	Claims         Claims
	Expires        time.Time
	ContinuationID string
	StepUp         bool
}

type tokenReply struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Scope       string `json:"scope"`
}

func (c *Client) callback(ctx context.Context, db PendingStore, r *http.Request) (Pending, string, error) {
	if db == nil || r == nil || r.URL == nil || r.Method != http.MethodGet || r.Host != c.host ||
		r.URL.Path != CallbackPath || r.URL.RawPath != "" || r.URL.Fragment != "" ||
		r.URL.User != nil || len(r.URL.RawQuery) > 4096 ||
		(r.URL.IsAbs() && (r.URL.Scheme != "https" || r.URL.Host != c.host)) {
		return Pending{}, "", ErrCallback
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) != 3 || len(q["state"]) != 1 || len(q["iss"]) != 1 || q.Get("iss") != c.issuer ||
		!validRandom(q.Get("state")) || (len(q["code"]) != 1 && len(q["error"]) != 1) ||
		(len(q["code"]) == 1 && !validRandom(q.Get("code"))) {
		return Pending{}, "", ErrCallback
	}
	cookies := r.CookiesNamed(CookieName)
	if len(cookies) != 1 || !validRandom(cookies[0].Value) {
		return Pending{}, "", ErrCallback
	}
	state, binding, now := digest(q.Get("state")), digest(cookies[0].Value), c.now()
	pending, err := db.Take(ctx, state, binding, now)
	if err != nil || pending.StateDigest != state || pending.BindingDigest != binding || !pending.Expires.After(now) ||
		pending.Issuer != c.issuer || pending.ClientID != c.credentials.ClientID ||
		pending.RedirectURI != c.origin+CallbackPath || !validRandom(pending.Verifier) ||
		!validLogin(pending.Login) || !uuidPattern.MatchString(pending.OrganizationID) {
		return Pending{}, "", ErrCallback
	}
	if q.Has("error") {
		return pending, "", ErrDenied
	}
	return pending, q.Get("code"), nil
}

// CompleteLogin consumes one browser-bound callback, exchanges the code once,
// and checks the resulting grant before returning it to a server-side caller.
// It does not issue a session cookie or deliver a grant to a device.
func (c *Client) CompleteLogin(ctx context.Context, db PendingStore, r *http.Request) (Grant, error) {
	pending, code, err := c.callback(ctx, db, r)
	if err != nil {
		return Grant{ContinuationID: pending.ContinuationID, StepUp: pending.StepUp}, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {pending.RedirectURI}, "code_verifier": {pending.Verifier}}
	var token tokenReply
	issued := c.now()
	if err := c.post(ctx, "/token", form, &token); err != nil {
		return Grant{}, err
	}
	if !validRandom(token.AccessToken) {
		return Grant{}, ErrRemote
	}
	accepted := false
	defer func() {
		if !accepted {
			// A cancelled browser request must not suppress best-effort cleanup.
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = c.Revoke(cleanup, token.AccessToken)
		}
	}()
	if token.TokenType != "Bearer" || token.Scope != pending.Scope || token.ExpiresIn <= 0 || token.ExpiresIn > 86400 {
		return Grant{}, ErrInactive
	}
	claims, err := c.Introspect(ctx, token.AccessToken, pending.OrganizationID, pending.ExpectedSubject, pending.Scope)
	if err != nil {
		return Grant{}, err
	}
	now := c.now()
	// A step-up must represent this challenge, not another recent login.
	if pending.StepUp && (claims.MFATime < pending.Expires.Add(-LoginLifetime).Unix() || now.Sub(time.Unix(claims.MFATime, 0)) > MaxMFAAge) {
		return Grant{}, ErrInactive
	}
	expiry := issued.Add(time.Duration(token.ExpiresIn) * time.Second)
	if limit := time.Unix(claims.Expires, 0); limit.Before(expiry) {
		expiry = limit
	}
	if !expiry.After(now) || !pending.Expires.After(now) {
		return Grant{}, ErrInactive
	}
	accepted = true
	return Grant{AccessToken: token.AccessToken, Claims: claims, Expires: expiry, ContinuationID: pending.ContinuationID, StepUp: pending.StepUp}, nil
}
