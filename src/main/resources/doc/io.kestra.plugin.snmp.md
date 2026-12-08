# How to use the SNMP plugin

Send SNMP traps and inform notifications from Kestra flows.

## Common properties

Set `host` (default `localhost`) and `port` (default `162`). Set `snmpVersion` to `v2c` (default), `v1` (`SendTrap` only), or `v3` (`SendTrap`). For SNMPv1/v2c, set `community` (v1/v2c transmit community strings in plaintext; store credentials as [secrets](https://kestra.io/docs/concepts/secret)). For SNMPv3 (`SendTrap`), configure the `v3` object with `username` (required), `authProtocol` and `authPassword` for authentication, and `privProtocol` and `privPassword` for encryption:
- **Authentication (`authProtocol`)**: prefer `SHA256`, `SHA384`, or `SHA512` (`SHA224` is also supported). `MD5` and `SHA` (SHA-1) are legacy, cryptographically weak (CWE-327), and deprecated — retained only for compatibility with old devices that support no stronger algorithm.
- **Privacy (`privProtocol`)**: prefer `AES128`. `AES192` and `AES256` are also supported, but use SNMP4J's non-standard key extension (RFC 3826 standardizes only AES-128) and must match what your receiving manager expects. `DES` is legacy, cryptographically weak (CWE-327, 56-bit key), and deprecated — retained only for compatibility with old devices that support no stronger algorithm.

Set `timeoutMs` to control the send timeout (default 1500 ms). Set connection properties on each task.

## Tasks

`SendTrap` sends a fire-and-forget SNMP v1/v2c/v3 trap — set `trapOid` (required). Add variable bindings via `bindings` (a list of objects with `oid` and `value`). For SNMPv3 traps, the sender engine ID is generated per run, so the receiving manager must accept the v3 user without a fixed engine ID.

`SendInform` sends an SNMPv2c inform (`snmpVersion: "v2c"`) and waits for an acknowledgement — supports the common target, `community`, `trapOid`, `bindings`, and `timeoutMs` properties plus `retries` (default 1). The output includes `acknowledged` (boolean), `error`, and `responseText`.
