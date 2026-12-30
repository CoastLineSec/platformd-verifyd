# User Verification

`platformd-verifyd` implements the
[`io.platformd.Verify` Varlink interface](../src/verify/io.platformd.Verify.varlink)
on `/run/platformd-verifyd/io.platformd.Verify`. The service authenticates
the user identified by the peer UID. It does not authorize an operation.

## Selecting a session

An eligible logind session belongs to the caller's UID, is active and
local, and has `LockedHint` set to false. If the calling process belongs
to a session, that session must be eligible even when `sessionId` names
a different session.

Set `sessionId` to request a specific eligible session. The service never
substitutes another session. An empty `sessionId` selects the calling
process's session.

If logind reports that the process has no session (`-ENODATA`), the
process may still name an eligible session. In this case an empty
`sessionId` requires exactly one eligible session for the UID. Other
lookup errors deny verification.

Processes started by the shared user service manager may have no session,
regardless of where the request originated. Locality is a property of the
selected session, not proof of the caller's location.

Pass a short description of the operation in `reason`. The service records
this text in the journal and may display it with a password request.

## Processing replies

* `VerifyUser` returns the verification result directly.
* `VerifyUserWithMessages` additionally reports PAM informational and error
  messages.
* `VerifyUserWithContext` provides the same messages and associates a
  challenge, audience, and operation digest with the verification.

For the latter two methods, set `more` to true. Expect up to 32 intermediate
replies, each containing a `message` with at most 1024 bytes of `text`.
Display messages as plain text. Neither an `info` nor an `error` message
determines the outcome. Do not solicit a response. PAM password requests
use the per-user systemd password interface.

The final reply to a streaming call contains a `result` or a Varlink
error. A complete result contains `verified`, `method`, and `realtimeUSec`.
Check that `verified` is true. The `method` field identifies the PAM
service, not the factor used. A lost connection does not establish success.

## Cancellation and reporting

Close the connection to cancel an outstanding call. The service also
cancels verification if the session becomes ineligible, logind disappears,
or the system prepares to sleep. Pending requests do not resume on wake.
New requests fail with `SessionNotEligible` while the system prepares to
sleep or the sleep state is unknown. The service reads `PreparingForSleep`
at startup and whenever logind acquires its bus name.

Cancelled requests do not record a successful verification. A new request for
the same UID may return `Busy` until the previous worker has exited.

Event submission to `platformd-trustd` is asynchronous. A successful reply
does not imply that the event has been recorded. Applications requiring
evidence for a particular operation must check for the matching context
independently. Do not fall back to ordinary verification if contextual
verification is unavailable.

See [platformd-verifyd.service(8)](../man/platformd-verifyd.service.xml)
for the context format and timeouts.
