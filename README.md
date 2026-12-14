# go-ghost-members

Reads Ghost members and verifies their signed identity proofs, for Go applications
that let a Ghost site's members sign in.

```go
import ghost "github.com/wombats-kode/go-ghost-members"

client, err := ghost.NewPublic(ghost.Config{
	SiteID: siteID, Release: ghost.MinRelease, // then the release the site last reported
	PublicURL: publicURL, AdminURL: adminURL, AdminKey: adminKey,
})
release, err := client.CheckIntegrationCompatibility(ctx) // when connecting a site
member, err := client.VerifyIdentity(ctx, proof)          // when a member signs in
```

This is not a login system. Each application keeps its own sessions, approvals,
permissions, stored keys and settings pages. Link accounts by the member's UUID and
site, never by email.

## Supported Ghost releases

Any plain Ghost 6 release from 6.67.0. There is no list to maintain: a new Ghost 6
release needs no change here or in the applications. Ghost 7, older releases and
custom builds are refused with `ErrUnsupportedRelease`.

When a site's release changes, `Config.Observe` is called so the application can check
the connection again.

A daily workflow tests each new Ghost release. A pass is recorded as a closed issue. An
open "Ghost x.y.z failed" issue means this module may need a fix, then a new version
in each application.

To try other releases on staging only, build with `-tags ghoststaging` and set
`GHOST_STAGING_ANY_RELEASE=true`.

## Tests

```sh
go test -race ./...
python3 scripts/verify-ghost.py 6.83.0   # against a real, disposable Ghost; needs Podman
```

`testdata/ghost669.json` holds synthetic members and proofs produced by Ghost 6.69.0's
own code. Its signing key was discarded, so it contains no working credentials.
