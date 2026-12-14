package ghost

import (
	"context"
	"encoding/json"
	"strconv"
	"unicode/utf8"
)

type Option struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type Options struct {
	Labels []Option `json:"labels"`
	Tiers  []Option `json:"tiers"`
}

// ReadOptions returns complete, bounded, site-local label/tier choices. A partial
// list or malformed pagination fails rather than silently dropping conditions.
func (c *Client) ReadOptions(ctx context.Context) (Options, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if err := c.checkRelease(ctx); err != nil {
		return Options{}, err
	}
	out := Options{Labels: []Option{}, Tiers: []Option{}}
	for _, resource := range []string{"labels", "tiers"} {
		entries := []Option{}
		seen := map[string]bool{}
		for page := 1; page <= 10; page++ {
			var body map[string]json.RawMessage
			if err := c.get(ctx, c.adminBase+resource+"/?limit=100&fields=id,name&page="+strconv.Itoa(page), true, &body); err != nil {
				return Options{}, err
			}
			var batch []Option
			var meta struct {
				Pagination struct {
					Total *int `json:"total"`
					Next  *int `json:"next"`
				} `json:"pagination"`
			}
			if json.Unmarshal(body[resource], &batch) != nil || batch == nil || len(batch) > 100 || json.Unmarshal(body["meta"], &meta) != nil || meta.Pagination.Total == nil || *meta.Pagination.Total > 1000 || *meta.Pagination.Total < 0 {
				return Options{}, ErrUnavailable
			}
			for _, o := range batch {
				if !hexID(o.ID) || seen[o.ID] || !utf8.ValidString(o.Name) || len(o.Name) == 0 || len(o.Name) > 1000 {
					return Options{}, ErrUnavailable
				}
				seen[o.ID] = true
				entries = append(entries, o)
			}
			if meta.Pagination.Next == nil {
				if len(entries) != *meta.Pagination.Total {
					return Options{}, ErrUnavailable
				}
				break
			}
			if *meta.Pagination.Next != page+1 || len(batch) == 0 || page == 10 {
				return Options{}, ErrUnavailable
			}
		}
		if resource == "labels" {
			out.Labels = entries
		} else {
			out.Tiers = entries
		}
	}
	return out, nil
}
