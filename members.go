package ghost

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Member contains only identity/display fields and policy inputs. Raw upstream
// profiles, subscription billing details and identity tokens are never retained.
type Member struct {
	ID         string
	UUID       string
	Email      string
	Name       string
	Membership Membership
}

// Membership must be freshly read from Ghost. Complete means all labels, tiers and
// subscription data needed for policy were read; it does not mean a signed identity
// proof suffices. Status stays authoritative even when its entitlements expire.
type Membership struct {
	SiteID       string
	MemberUUID   string
	Complete     bool
	Status       string
	LabelIDs     []string
	Entitlements []Entitlement
}

// Entitlement is one paid, comped or gift subscription to a tier.
type Entitlement struct {
	Kind     string
	State    string
	TierID   string
	StartsAt time.Time
	EndsAt   time.Time
	NoExpiry bool
}

// MemberSummary is the deliberately small member-search result. Search never
// returns membership policy, labels, tiers or subscription data.
type MemberSummary struct {
	ID, UUID, Email, Name string
}

type memberSearchResponse struct {
	Members []struct {
		ID, UUID, Email, Name string
	} `json:"members"`
	Meta struct {
		Pagination struct {
			Page, Pages, Limit, Total int
			Next, Prev                *int
		} `json:"pagination"`
	} `json:"meta"`
}

// SearchMembers asks Ghost to perform a bounded case-insensitive contains query
// over member name and email. It never downloads the publication's member list.
func (c *Client) SearchMembers(ctx context.Context, query string, page int) ([]MemberSummary, int, error) {
	query = strings.TrimSpace(query)
	if utf8.RuneCountInString(query) < 3 || utf8.RuneCountInString(query) > 100 || page < 1 || page > 10000 {
		return nil, 0, ErrMemberNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if err := c.checkRelease(ctx); err != nil {
		return nil, 0, err
	}
	escaped := strings.ReplaceAll(query, "'", "\\'")
	filter := "(name:~'" + escaped + "',email:~'" + escaped + "')"
	values := url.Values{"filter": {filter}, "fields": {"id,uuid,email,name"}, "limit": {"20"}, "page": {strconv.Itoa(page)}, "order": {"name asc,email asc,id asc"}}
	var body memberSearchResponse
	if err := c.get(ctx, c.adminBase+"members/?"+values.Encode(), true, &body); err != nil {
		return nil, 0, err
	}
	p := body.Meta.Pagination
	if p.Page != page || p.Limit != 20 || p.Total < 0 || p.Pages < 0 || (p.Total == 0 && (p.Pages > 1 || len(body.Members) != 0)) || (p.Total > 0 && p.Pages < page) || len(body.Members) > 20 {
		return nil, 0, ErrUnavailable
	}
	results := make([]MemberSummary, 0, len(body.Members))
	for _, m := range body.Members {
		if !hexID(m.ID) || !uuidID(m.UUID) || !emailSubject(m.Email) || !utf8.ValidString(m.Name) || utf8.RuneCountInString(m.Name) > 200 {
			return nil, 0, ErrUnavailable
		}
		results = append(results, MemberSummary{ID: m.ID, UUID: m.UUID, Email: m.Email, Name: strings.TrimSpace(m.Name)})
	}
	return results, p.Pages, nil
}

type wireTier struct {
	ID     string          `json:"id"`
	Expiry json.RawMessage `json:"expiry_at"`
}

type wireSubscription struct {
	ID     *string         `json:"id"`
	Status string          `json:"status"`
	Start  json.RawMessage `json:"start_date"`
	End    json.RawMessage `json:"current_period_end"`
	Tier   *wireTier       `json:"tier"`
	Price  *struct {
		ID   *string `json:"id"`
		Tier *struct {
			ID string `json:"tier_id"`
		} `json:"tier"`
	} `json:"price"`
}

type wireMember struct {
	ID     string `json:"id"`
	UUID   string `json:"uuid"`
	Email  string `json:"email"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Labels []struct {
		ID string `json:"id"`
	} `json:"labels"`
	Subscriptions []wireSubscription `json:"subscriptions"`
	Tiers         []wireTier         `json:"tiers"`
}

type memberResponse struct {
	Members []wireMember `json:"members"`
	Meta    struct {
		Pagination struct {
			Total *int `json:"total"`
			Next  *int `json:"next"`
		} `json:"pagination"`
	} `json:"meta"`
}

// ReadMember rechecks a known immutable identity on every protected operation.
// Both identifiers must come from the server-stored identity for this client's site.
func (c *Client) ReadMember(ctx context.Context, id, uuid string) (Member, error) {
	if !hexID(id) || !uuidID(uuid) {
		return Member{}, ErrMemberNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if err := c.checkRelease(ctx); err != nil {
		return Member{}, err
	}
	var body memberResponse
	if err := c.get(ctx, c.adminBase+"members/"+id+"/?include=tiers", true, &body); err != nil {
		return Member{}, err
	}
	if len(body.Members) != 1 {
		return Member{}, ErrUnavailable
	}
	if body.Members[0].ID != id || body.Members[0].UUID != uuid {
		return Member{}, ErrMemberNotFound
	}
	return c.normalizeMember(body.Members[0])
}

// FindMember resolves an owner-entered UUID using an exact, bounded server lookup.
func (c *Client) FindMember(ctx context.Context, uuid string) (Member, error) {
	if !uuidID(uuid) {
		return Member{}, ErrMemberNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if err := c.checkRelease(ctx); err != nil {
		return Member{}, err
	}
	m, err := c.findMember(ctx, "uuid", uuid)
	if err != nil {
		return Member{}, err
	}
	if m.UUID != uuid {
		return Member{}, ErrMemberNotFound
	}
	return m, nil
}

// FindMemberByEmail resolves an owner-entered email with the same exact, bounded
// lookup; letter case is ignored when comparing the address Ghost returns.
func (c *Client) FindMemberByEmail(ctx context.Context, email string) (Member, error) {
	if !emailSubject(email) {
		return Member{}, ErrMemberNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if err := c.checkRelease(ctx); err != nil {
		return Member{}, err
	}
	m, err := c.findMember(ctx, "email", email)
	if err != nil {
		return Member{}, err
	}
	if !strings.EqualFold(m.Email, email) {
		return Member{}, ErrMemberNotFound
	}
	return m, nil
}

func (c *Client) memberByEmail(ctx context.Context, email string) (Member, error) {
	m, err := c.findMember(ctx, "email", email)
	if err != nil {
		return Member{}, err
	}
	if m.Email != email {
		return Member{}, ErrMemberNotFound
	}
	return m, nil
}

func (c *Client) findMember(ctx context.Context, field, value string) (Member, error) {
	// Ghost 6.69 NQL unescapes the enclosing quote only; backslashes are literal.
	// Doubling backslashes would change the email being looked up.
	escaped := strings.ReplaceAll(value, "'", "\\'")
	query := url.Values{"filter": {field + ":'" + escaped + "'"}, "limit": {"2"}, "include": {"tiers"}}
	var body memberResponse
	if err := c.get(ctx, c.adminBase+"members/?"+query.Encode(), true, &body); err != nil {
		return Member{}, err
	}
	total := body.Meta.Pagination.Total
	if total == nil {
		return Member{}, ErrUnavailable
	}
	if *total == 0 && len(body.Members) == 0 {
		return Member{}, ErrMemberNotFound
	}
	if *total != 1 || len(body.Members) != 1 || body.Meta.Pagination.Next != nil {
		return Member{}, ErrUnavailable
	}
	return c.normalizeMember(body.Members[0])
}

func (c *Client) normalizeMember(w wireMember) (Member, error) {
	if !hexID(w.ID) || !uuidID(w.UUID) || !emailSubject(w.Email) || w.Labels == nil || w.Subscriptions == nil || w.Tiers == nil {
		return Member{}, ErrUnavailable
	}
	switch w.Status {
	case "free", "paid", "comped", "gift":
	default:
		return Member{}, ErrUnavailable
	}
	m := Membership{SiteID: c.siteID, MemberUUID: w.UUID, Status: w.Status}
	for _, label := range w.Labels {
		if !hexID(label.ID) {
			return Member{}, ErrUnavailable
		}
		m.LabelIDs = append(m.LabelIDs, label.ID)
	}
	tiers := map[string]wireTier{}
	for _, tier := range w.Tiers {
		if !hexID(tier.ID) || tiers[tier.ID].ID != "" {
			return Member{}, ErrUnavailable
		}
		tiers[tier.ID] = tier
	}
	for _, sub := range w.Subscriptions {
		if sub.ID == nil || sub.Price == nil || sub.Price.ID == nil || sub.Price.Tier == nil || !hexID(sub.Price.Tier.ID) || sub.Status == "" {
			return Member{}, ErrUnavailable
		}
		if w.Status == "free" {
			// Authoritatively free members may retain canceled Stripe history.
			// Live/ambiguous entitlements cannot be silently treated as free.
			if *sub.ID == "" || sub.Status != "canceled" {
				return Member{}, ErrUnavailable
			}
			continue
		}
		kind := "paid"
		if *sub.ID == "" {
			if (w.Status != "comped" && w.Status != "gift") || *sub.Price.ID != "" || sub.Status != "active" {
				return Member{}, ErrUnavailable
			}
			kind = w.Status
		}
		e := Entitlement{Kind: kind, State: sub.Status, TierID: sub.Price.Tier.ID}
		var err error
		e.StartsAt, err = wireTime(sub.Start, false)
		if err != nil {
			return Member{}, err
		}
		e.EndsAt, err = wireTime(sub.End, kind == "comped")
		if err != nil {
			return Member{}, err
		}
		if sub.Tier != nil && sub.Tier.ID != e.TierID {
			return Member{}, ErrUnavailable
		}
		if kind != "paid" {
			tier, ok := tiers[e.TierID]
			if !ok {
				return Member{}, ErrUnavailable
			}
			expiry, err := wireTime(tier.Expiry, kind == "comped")
			if err != nil || !expiry.Equal(e.EndsAt) {
				return Member{}, ErrUnavailable
			}
			e.NoExpiry = expiry.IsZero() // explicit null in BOTH comped expiry fields
		}
		m.Entitlements = append(m.Entitlements, e)
	}
	if w.Status == "free" && len(w.Tiers) != 0 {
		return Member{}, ErrUnavailable
	}
	m.Complete = true
	return Member{ID: w.ID, UUID: w.UUID, Email: w.Email, Name: w.Name, Membership: m}, nil
}

func wireTime(raw json.RawMessage, nullable bool) (time.Time, error) {
	if nullable && string(raw) == "null" {
		return time.Time{}, nil
	}
	var value string
	if json.Unmarshal(raw, &value) != nil || value == "" {
		return time.Time{}, ErrUnavailable
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || t.IsZero() {
		return time.Time{}, ErrUnavailable
	}
	return t, nil
}

func uuidID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	_, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	return err == nil && strings.ToLower(s) == s
}

// MemberName is how an administrator recognises a member in a list.
type MemberName struct{ Name, Email string }

// ReadMemberNames reads the names and addresses of up to 50 members by their
// Ghost IDs in one bounded request, for an administrator's list. Members Ghost no
// longer has are left out; an unreadable answer is ErrUnavailable.
func (c *Client) ReadMemberNames(ctx context.Context, ids []string) (map[string]MemberName, error) {
	out := map[string]MemberName{}
	if len(ids) == 0 {
		return out, nil
	}
	if len(ids) > 50 {
		return nil, ErrUnavailable
	}
	for _, id := range ids {
		if !hexID(id) {
			return nil, ErrMemberNotFound
		}
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if err := c.checkRelease(ctx); err != nil {
		return nil, err
	}
	query := url.Values{"filter": {"id:[" + strings.Join(ids, ",") + "]"}, "limit": {"50"}}
	var body memberResponse
	if err := c.get(ctx, c.adminBase+"members/?"+query.Encode(), true, &body); err != nil {
		return nil, err
	}
	if body.Meta.Pagination.Next != nil {
		return nil, ErrUnavailable
	}
	for _, m := range body.Members {
		if hexID(m.ID) && emailSubject(m.Email) {
			out[m.ID] = MemberName{Name: m.Name, Email: m.Email}
		}
	}
	return out, nil
}
