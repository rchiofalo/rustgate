# ADR 0040: MAVLink obligations fail closed

- **Status:** Accepted
- **Date:** 2026-12-08
- **Deciders:** maintainer
- **Related:** #1858, #1852 / #1853 (the CRC_EXTRA table review that found
  this), ADR 0027 (MaskPoint fails closed, which kept MAVLink out), ADR
  0020 §7 (the MAVLink obligation actuators), #857 (cross-domain inspection
  obligations)

## Context

Authorization obligations are the only way a policy can change what a
recipient receives from a MAVLink link. Policy rules match a destination
(direct, group, broadcast, federation, NATS subject), never a MAVLink
message ID, so everything below depends on the obligation actuators.

Each actuator knew a few messages and forwarded the rest unchanged:

- **`MaskPoint`** zeroed `GLOBAL_POSITION_INT` and forwarded every other
  MAVLink frame, audited as `forwarded_binary`. ADR 0027 made `MaskPoint`
  fail closed for binary protocols but kept MAVLink out, on the
  assumption that a frame `mask_position` cannot place "is genuinely
  point-less". That was already false: `GPS_RAW_INT`,
  `GLOBAL_POSITION_INT_COV`, `GPS_GLOBAL_ORIGIN`, the mission items and
  the position targets all carry coordinates and were forwarded intact.
- **`MaskCommand`** neutralised `COMMAND_LONG`, `COMMAND_INT` and
  `MANUAL_CONTROL` only. `SET_MODE`, `PARAM_SET`, mission uploads,
  setpoints and `RC_CHANNELS_OVERRIDE` were forwarded, although the
  obligation is documented as "telemetry still flows, but commands are
  neutralised".
- **`DegradePosition`** and **`StripPii`** are best-effort CoT controls
  (#857) that forward any non-XML payload unchanged, so every MAVLink
  frame passed through at full precision and with its free text.

Each new message the decoder accepts widened all four gaps, which is why
#1853 could not simply accept the whole dialect.

## Decision

Classify every MAVLink message the decoder accepts, and make each
obligation forward only what the classification proves safe. Withhold
everything else from the recipient.

1. `rustgate_mavlink::obligations::CLASSIFIED` records three flags per
   message ID:
   - **position**: latitude and longitude, local x / y, altitude or
     height (including barometric pressure, which gives altitude), or
     velocity, since with a known starting point those are enough to
     reconstruct the position. Attitude and heading alone do not count.
   - **command**: anything that asks the vehicle to do or send something
     or changes its state (commands, mode and parameter writes, mission
     transfer, setpoints, requests). It also covers input a vehicle acts
     on when it receives it: sensor, battery, time, radio and engine
     readings, a `GLOBAL_POSITION_INT` it may be following, heartbeats
     (the GCS-loss failsafe) and acknowledgements. A recipient may relay
     frames to a vehicle, so these count. `PING` does not.
   - **identity**: an operator or device identity, a credential, or free
     text.
2. A message that is not in the table, and a frame whose header does not
   parse, is treated as all three.
3. A test requires every message in the decoder's CRC_EXTRA table to be
   classified, so the decision is made when a message is let in.
4. The router applies the obligations to MAVLink as follows:
   - **`MaskPoint`**: `GLOBAL_POSITION_INT` is masked in place. Its
     position and altitude are zeroed as before, now its velocity too,
     and its heading is set to the spec's "unknown" value (`UINT16_MAX`)
     so a masked frame is not read as "heading north". A frame without a position forwards unchanged and is no
     longer audited, since nothing failed. Any other frame is withheld.
   - **`DegradePosition`**: the same as `MaskPoint`. MAVLink has no
     precision-reducing actuator, so `GLOBAL_POSITION_INT` is masked
     fully, stricter than the obligation asks.
   - **`StripPii`**: a frame with an identity is withheld; any other frame
     forwards.
   - **`MaskCommand`**: a frame flagged as a command is withheld, including
     an unparseable one. With `MaskPayload` in the same list, the frame
     is withheld rather than replaced by `MaskPayload`'s HEARTBEAT, which
     is itself vehicle input; the result is the same whether a policy
     puts the two on one side or splits them between Send and Receive.
5. A withheld frame is not delivered to that recipient. The obligation
   returns `ObligationError::Withheld`, which every caller already treats
   as "drop this copy", and records `authz.obligation_failed` with
   `recovery = "dropped"`:
   - reason `mavlink_withheld` for the position and identity obligations;
   - reason `mask_command_refused` for `MaskCommand`.

   The router counts a withheld copy under the drop reason
   `obligation_withheld`, not `obligation_failed`, and does not include it
   in the per-fan-out "messages dropped" warning: withholding is the
   policy working, not a fault. In a multicast, a recipient whose copy
   was withheld for one group is not sent the frame through another.
   Once a frame is withheld, the remaining known obligations are skipped,
   but an unknown obligation variant is still audited.

   A placeholder was considered and rejected: the zeroed HEARTBEAT that
   `MaskPayload` uses reports the vehicle as disarmed in mode 0. Sent in
   place of, say, a 5 Hz GPS stream, it would flood the recipient with
   false state next to the real heartbeat.
6. `InjectMarking` is unchanged. A marking cannot be written into a
   binary frame, and dropping all MAVLink under it would make MAVLink
   unusable across a marked boundary; that needs its own decision.
7. The rules apply to frames from the MAVLink listener
   (`source_protocol = "mavlink"`, set only there). Raw MAVLink bytes
   carried by another transport, such as an MQTT payload, are treated as
   that transport's payload. Non-MAVLink binary protocols keep their
   behaviour: `MaskPoint` fails closed (ADR 0027), and the cross-domain
   obligations stay best effort.

This supersedes the MAVLink exception in ADR 0027.

## Alternatives considered

- **Extend each actuator's list of messages to remove.** Every message
  added to the decoder would need its own masker or entry in each list,
  and a forgotten one would leak. Listing what is safe fails closed by
  construction.
- **Replace a withheld frame with a placeholder HEARTBEAT.** Rejected,
  see point 5.
- **Write per-message maskers now** (zeroing the coordinates of
  `GPS_RAW_INT`, `HOME_POSITION` and so on). Better fidelity, but each
  needs its own byte layout and tests. The classification makes them
  optional: a masker can be added per message later, and until then the
  frame is withheld rather than leaked.

## Consequences

- A recipient under `MaskPoint` or `DegradePosition` no longer receives
  `GPS_RAW_INT`, the local-position messages, mission items, position
  targets, `VFR_HUD` or the altitude-bearing IMU, wind and rangefinder
  messages. It receives `GLOBAL_POSITION_INT` with every position,
  altitude, velocity and heading field zeroed.
- Under `StripPii` it no longer receives `STATUSTEXT` or
  `AUTOPILOT_VERSION`.
- Under `MaskCommand` it receives only plain status: attitude, IMU, EKF
  and estimator status, vibration, ESC telemetry and the like. It no
  longer receives heartbeats, position, battery, system time, radio
  status, parameter or mission traffic.
- `MaskPoint` and the cross-domain obligations no longer write one
  `authz.obligation_failed` event per position-free MAVLink frame, which
  removes most of their audit volume. Withheld frames still write one
  event each, per recipient, and are counted as `obligation_withheld`.
  Under `MaskCommand` that includes every heartbeat, so a MAVLink group
  with `MaskCommand` recipients produces a steady audit stream.
- `DegradePosition` gives MAVLink recipients no position rather than a
  coarse one, until a precision-reducing actuator exists.
- Adding a message to the CRC_EXTRA table now requires classifying it.
