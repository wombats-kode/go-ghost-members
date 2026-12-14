package ghost

import (
	"bytes"
	"context"
	"encoding/hex"
	"image"
	_ "image/jpeg"
	"image/png"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func ValidBaseURL(value string) error { _, err := baseURL(value); return err }

// BaseURL returns a Ghost base URL normalised with a trailing slash, or
// ErrConfiguration when it is not a plain https URL.
func BaseURL(value string) (string, error) { return baseURL(value) }
func ValidContentKey(value string) bool {
	b, err := hex.DecodeString(value)
	return err == nil && len(b) == 13
}

// CheckContent verifies the Content API key using the public settings endpoint.
// Errors never contain the request URL, which carries the Content key.
func (c *Client) CheckContent(ctx context.Context, apiURL, key string) error {
	base, err := baseURL(apiURL)
	if err != nil || !ValidContentKey(key) {
		return ErrConfiguration
	}
	var body struct {
		Settings map[string]any `json:"settings"`
	}
	if err = c.get(ctx, base+"ghost/api/content/settings/?key="+url.QueryEscape(key), false, &body); err != nil {
		return err
	}
	if len(body.Settings) == 0 {
		return ErrUnavailable
	}
	return nil
}

// PublicSettings are the publication settings an appearance import may use.
// Logo is an absolute URL on the publication; AccentColor may be empty.
type PublicSettings struct{ Title, AccentColor, Logo, Icon, Origin string }

// ReadPublicSettings reads publication branding from the Content API's public settings.
func (c *Client) ReadPublicSettings(ctx context.Context, apiURL, key string) (PublicSettings, error) {
	base, err := baseURL(apiURL)
	if err != nil || !ValidContentKey(key) {
		return PublicSettings{}, ErrConfiguration
	}
	var body struct {
		Settings struct {
			Title       string `json:"title"`
			AccentColor string `json:"accent_color"`
			Logo        string `json:"logo"`
			Icon        string `json:"icon"`
		} `json:"settings"`
	}
	if err = c.get(ctx, base+"ghost/api/content/settings/?key="+url.QueryEscape(key), false, &body); err != nil {
		return PublicSettings{}, err
	}
	return PublicSettings{Title: body.Settings.Title, AccentColor: body.Settings.AccentColor, Logo: body.Settings.Logo, Icon: body.Settings.Icon}, nil
}

// BrandImage returns a bounded, re-encoded image from the publication origin.
// Redirects and private network destinations are refused; no URL is logged.
func BrandImage(ctx context.Context, origin, raw string) ([]byte, error) {
	base, err := url.Parse(origin)
	u, e := url.Parse(raw)
	if err != nil || e != nil || base.Scheme != "https" || u.Scheme != "https" || u.User != nil || !strings.EqualFold(u.Host, base.Host) || u.Fragment != "" {
		return nil, ErrConfiguration
	}
	client := &http.Client{Transport: workspaceTransport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, ErrConfiguration
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if err != nil || len(data) > 2<<20 {
		return nil, ErrUnavailable
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || (format != "png" && format != "jpeg") || config.Width <= 0 || config.Height <= 0 || int64(config.Width)*int64(config.Height) > 4_000_000 {
		return nil, ErrUnavailable
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, ErrUnavailable
	}
	var out bytes.Buffer
	if err = png.Encode(&out, img); err != nil || out.Len() > 4<<20 {
		return nil, ErrUnavailable
	}
	return out.Bytes(), nil
}
