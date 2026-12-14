// Package ghost reads Ghost members and verifies their signed identity proofs.
// It is not a login flow: callers must separately enforce browser binding,
// confirmation, session lifecycle, approvals and transactional authorization.
package ghost

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// MinRelease is the oldest accepted Ghost release. Use it as Config.Release until a
// connection's real release is known.
const MinRelease = "6.67.0"

var ghost6Release = regexp.MustCompile(`^6\.([0-9]{1,4})\.[0-9]{1,4}$`)

// Accepted reports whether a Ghost release is supported: any plain Ghost 6 release
// from MinRelease on, so Ghost updates (weekly on Ghost(Pro)) cause no outages and
// need no new version of this module. Identity checks do not depend on it. Ghost 7,
// older releases and custom build identifiers are refused.
func Accepted(release string) bool {
	if stagingAccepted(release) {
		return true
	}
	m := ghost6Release.FindStringSubmatch(release)
	if m == nil {
		return false
	}
	minor, err := strconv.Atoi(m[1])
	return err == nil && minor >= 67
}

const operationTimeout = 3 * time.Second

var (
	ErrConfiguration      = errors.New("invalid Ghost adapter configuration")
	ErrUnsupportedRelease = errors.New("unsupported Ghost release")
	ErrUnavailable        = errors.New("Ghost verification unavailable")
	ErrAccessGateway      = errors.New("Ghost is protected by Cloudflare Access")
	// ErrKeysRejected is Ghost refusing the integration's keys (401/403): the
	// integration was deleted, its keys regenerated or it lacks permission.
	ErrKeysRejected   = fmt.Errorf("%w: Ghost rejected the integration keys", ErrUnavailable)
	ErrInvalidProof   = errors.New("invalid Ghost identity proof")
	ErrMemberNotFound = errors.New("Ghost member not found")
)

// Config is operator-only configuration, never a request body. URLs are base
// publication/admin URLs (including a trailing subdirectory when applicable).
// AdminKey is resolved from a server secret reference, not stored in domain data.
type Config struct {
	SiteID    string
	Release   string
	PublicURL string
	AdminURL  string
	AdminKey  string
	// Observe, when set, is told the release Ghost reports whenever it differs
	// from Release, so the change can be recorded for platform admins.
	Observe func(ctx context.Context, release string)
}

type Client struct {
	siteID    string
	release   string
	issuer    string
	jwksURL   string
	adminBase string
	keyID     string
	key       []byte
	http      *http.Client
	now       func() time.Time
	observe   func(context.Context, string)
}

func New(cfg Config) (*Client, error) { return newClient(cfg, http.DefaultTransport) }

func newClient(cfg Config, transport http.RoundTripper) (*Client, error) {
	if !Accepted(cfg.Release) {
		return nil, ErrUnsupportedRelease
	}
	public, err := baseURL(cfg.PublicURL)
	if err != nil {
		return nil, err
	}
	admin, err := baseURL(cfg.AdminURL)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(cfg.AdminKey, ":")
	if cfg.SiteID == "" || len(parts) != 2 || !hexID(parts[0]) {
		return nil, ErrConfiguration
	}
	key, err := hex.DecodeString(parts[1])
	if err != nil || len(key) != 32 {
		return nil, ErrConfiguration
	}
	return &Client{
		siteID: cfg.SiteID, release: cfg.Release, issuer: public + "members/api", jwksURL: public + "members/.well-known/jwks.json",
		adminBase: admin + "ghost/api/admin/", keyID: parts[0], key: key, now: time.Now, observe: cfg.Observe,
		http: &http.Client{Transport: transport, Timeout: operationTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func baseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" ||
		strings.Contains(u.Path, "\\") || path.Clean("/"+u.Path) != strings.TrimSuffix(u.Path, "/") && u.Path != "" && u.Path != "/" {
		return "", ErrConfiguration
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/"
	return u.String(), nil
}

// CheckRelease reads the authenticated full build version. The public /site/
// version and Content-Version expose only major.minor and cannot qualify a patch.
func (c *Client) CheckRelease(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	return c.checkRelease(ctx)
}

func (c *Client) checkRelease(ctx context.Context) error {
	release, err := c.readRelease(ctx)
	if err != nil {
		return err
	}
	if release == c.release {
		return nil
	}
	// A refused release is observed too, so its failed check warns the organisation.
	if c.observe != nil {
		c.observe(ctx, release)
	}
	if !Accepted(release) {
		return ErrUnsupportedRelease
	}
	return nil
}

// DetectedRelease returns the authenticated full upstream version for a
// staging warning. It does not change the stored connection or grant access.
func (c *Client) DetectedRelease(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	return c.readRelease(ctx)
}

func (c *Client) readRelease(ctx context.Context) (string, error) {
	var body struct {
		Config struct {
			Version string `json:"version"`
		} `json:"config"`
	}
	if err := c.get(ctx, c.adminBase+"config/", true, &body); err != nil {
		return "", err
	}
	if body.Config.Version == "" {
		return "", ErrUnavailable
	}
	return body.Config.Version, nil
}

// get deliberately returns fixed errors: transport errors can contain URLs and
// upstream bodies can contain member PII. Neither should reach logs or clients.
func (c *Client) get(ctx context.Context, endpoint string, admin bool, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ErrUnavailable
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Version", "v6.0")
	if admin {
		now := c.now()
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "aud": "/admin/",
		})
		token.Header["kid"] = c.keyID
		signed, err := token.SignedString(c.key)
		if err != nil {
			return ErrUnavailable
		}
		req.Header.Set("Authorization", "Ghost "+signed)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound && admin && strings.Contains(req.URL.Path, "/members/") {
		return ErrMemberNotFound
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		location, e := url.Parse(res.Header.Get("Location"))
		if e == nil && location.Scheme == "https" && strings.HasSuffix(strings.ToLower(location.Hostname()), ".cloudflareaccess.com") && strings.HasPrefix(location.Path, "/cdn-cgi/access/login/") {
			return ErrAccessGateway
		}
	}
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return ErrKeysRejected
	}
	if res.StatusCode != http.StatusOK {
		return ErrUnavailable
	}
	const maxBody = 1 << 20
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil || len(body) > maxBody || json.Unmarshal(body, dst) != nil {
		return ErrUnavailable
	}
	return nil
}

func hexID(s string) bool {
	if len(s) != 24 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// CheckIntegration checks the pinned build and the read permissions required by
// member authorization. Responses are discarded; no member data leaves this call.
func (c *Client) CheckIntegration(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := c.checkRelease(ctx); err != nil {
		return err
	}
	return c.checkIntegrationReads(ctx)
}

// CheckIntegrationCompatibility discovers the authenticated full Ghost version,
// requires an Accepted one, then checks every required read.
// It is used only while connecting; later operations report any change from the
// release stored for the site through Config.Observe.
func (c *Client) CheckIntegrationCompatibility(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	release, err := c.readRelease(ctx)
	if err != nil {
		return "", err
	}
	if !Accepted(release) {
		return "", ErrUnsupportedRelease
	}
	if err = c.checkIntegrationReads(ctx); err != nil {
		return "", err
	}
	return release, nil
}

func (c *Client) checkIntegrationReads(ctx context.Context) error {
	for _, resource := range []string{"members", "labels", "tiers"} {
		var body map[string]json.RawMessage
		if err := c.get(ctx, c.adminBase+resource+"/?limit=1&fields=id", true, &body); err != nil {
			return err
		}
		var entries []json.RawMessage
		if len(body[resource]) == 0 || string(body[resource]) == "null" || json.Unmarshal(body[resource], &entries) != nil {
			return ErrUnavailable
		}
	}
	return nil
}
