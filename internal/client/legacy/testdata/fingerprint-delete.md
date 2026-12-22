# Fingerprint DELETE evidence

The empty/null cases in `TestFingerprintDeleteAcknowledgement` and
`TestSDKFingerprintClear` are **synthetic SDK compatibility cases**, not recorded
controller responses. They do not establish which body caused the historical
`TestAccUser_fingerprint` failure. No controller response fixture is claimed here.

Sources fetched from GitHub on December 21, 2026:

- The dependency's [OverrideUserFingerprint implementation](https://github.com/filipowm/go-unifi/blob/fa73d3cbd56d864d4f310c79ba006a7fbbf4cee0/unifi/user.go)
  selects DELETE for override zero and calls the v2
  `site/{site}/station/{mac}/fingerprint_override` endpoint. It supplies a struct
  response destination; this is client code, not a server response contract.
- Its [response handler](https://github.com/filipowm/go-unifi/blob/fa73d3cbd56d864d4f310c79ba006a7fbbf4cee0/unifi/requests.go#L100-L112)
  checks errors, skips decoding for zero Content-Length, and otherwise uses the
  JSON decoder. The [zero-length test](https://github.com/filipowm/go-unifi/blob/fa73d3cbd56d864d4f310c79ba006a7fbbf4cee0/unifi/requests_test.go#L114-L129)
  constructs an HTTP 200 response with an empty body. It is synthetic, uses
  `/test`, and identifies no controller version.
- The [original upstream endpoint addition](https://github.com/paultyng/go-unifi/commit/2f7eee3a6aad03280f6565937a337fadecad08b1)
  and [its discussion](https://github.com/paultyng/go-unifi/pull/38) contain no
  recorded DELETE response. The provider's [fingerprint acceptance test](https://github.com/paultyng/terraform-provider-unifi/blob/59fb4a64fb7b268996b1a3c02b7da8b9d6395fed/internal/provider/resource_user_test.go)
  checks that clearing yields override zero, without recording the response body.

The repository trees at those revisions contain no fingerprint DELETE recording.
The [Ubiquiti public Network API documentation](https://developer.ui.com/network/v11.1.65/gettingstarted)
did not provide a contract for this legacy v2 endpoint in this investigation.
The [historical failing job](https://github.com/KeenWill/terraform-provider-unifi/actions/runs/43116843272/job/130855521926)
identifies the failing DELETE but does not show its response body.

To close the evidence gap, obtain an existing sanitized recording for this exact
endpoint, with controller version, status, body bytes and Content-Length or
Transfer-Encoding. Replay it through `OverrideUserFingerprint` and the compatibility
transport. Until then, empty/null support is verified only as SDK compatibility;
the controller-specific regression remains unverified. No live controller was
contacted for this investigation.
