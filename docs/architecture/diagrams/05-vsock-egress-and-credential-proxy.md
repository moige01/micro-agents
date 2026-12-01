# 5. Zero-Trust `vsock` Egress & Credential Proxy Sequence

Covers outbound HTTP/HTTPS egress from a zero-`virtio-net` **Sandbox** through the **Guest Supervisor** loopback listener and native `virtio-vsock` Port `5002` into the in-process Rust **Credential Proxy**, including **Egress Policy** enforcement, host DNS + dial-time anti-SSRF IP blocklists, blind SNI-verified `CONNECT` tunneling vs. selective TLS MITM with an ephemeral per-**Sandbox** CA, host-locked `ma_sec_*` **Sentinel Token** substitution, `rest_read_only`/`git_read_only` L7 guards, `block_and_flag` exfiltration defense, passive SSE LLM token observation, and SQLite + **Object Store** audit logging. Every component uses canonical terminology from [`GLOSSARY.md`](../../../GLOSSARY.md).

**Authoritative references:** [ADR-0006](../../adr/0006-vsock-egress-and-host-credential-proxy.md), [ADR-0008](../../adr/0008-time-partitioned-sqlite-telemetry-and-observability-engine.md), [`v1-reference-scenario.md`](../v1-reference-scenario.md).

---

## 5A. Egress Policy, Anti-SSRF & Blind Tunnel vs. Selective MITM

Connection admission from the **Micro Agent** CLI through `vsock` Port `5002`, showing how plain allowlisted domains preserve certificate pinning via blind SNI-verified `CONNECT` while credential-injected or L7-filtered domains enter Selective TLS MITM (Diagram 5B).

```mermaid
sequenceDiagram
    autonumber
    participant Agent as Micro Agent CLI<br/>(Untrusted Sandbox)
    participant Sup as Guest Supervisor (PID 1)<br/>(127.0.0.1:{port} -> vsock 5002)
    participant Proxy as Runtime: Credential Proxy<br/>(hyper + tokio-rustls + rcgen)
    participant DNS as Host DNS &<br/>Anti-SSRF Dialer
    participant Up as Remote HTTPS Host
    participant Audit as ObservabilityService<br/>(audit_YYYY-Www.db +<br/>Object Store JSONL)

    Note over Agent,Sup: Zero virtio-net NIC (loopback lo only).<br/>If effective Egress Policy is empty (air-gapped), Guest Supervisor skips loopback bind & Host denies Port 5002.

    Agent->>Sup: TCP connect 127.0.0.1:{port}<br/>HTTP CONNECT host:443 (via HTTPS_PROXY)
    Sup->>Proxy: Open 1:1 native virtio-vsock stream on Port 5002<br/>(Raw TCP-equivalent bytes — no host CAP_NET_ADMIN / TAP)

    Proxy->>Proxy: Check per-Sandbox Quotas (active conns, req/min, bytes, idle)<br/>Evaluate Egress Policy (Runtime Ceiling ∩ Flow + Bound Profile Hosts)<br/>Reject Plaintext HTTP by Default (HTTPS-Only)

    alt Domain Denied by Egress Policy
        Proxy-->>Sup: HTTP 403 Forbidden (Policy Denied)
        Sup-->>Agent: 403 Forbidden
        Proxy--)Audit: Async Redacted Audit Row (Denied)
    else Domain Allowed
        Proxy->>DNS: Resolve Host DNS Strictly on Host
        DNS->>DNS: Dial-Time Anti-SSRF IP Blocklist:<br/>Reject loopback, RFC1918, 169.254.0.0/16, fe80::/10,<br/>CGNAT 100.64.0.0/10, IPv6 ULA fc00::/7, IPv4-mapped IPv6
        alt Resolved IP Blocked (SSRF / DNS Rebinding)
            DNS-->>Proxy: Dial Blocked
            Proxy-->>Sup: HTTP 403 Forbidden (SSRF Blocked)
            Sup-->>Agent: 403 Forbidden
            Proxy--)Audit: Async Audit Row (SSRF Blocked)
        else Resolved IP Permitted
            Proxy-->>Sup: HTTP 200 Connection Established
            Sup-->>Agent: 200 Connection Established
            alt Plain Allowlisted Domain (No Secret / No L7 Filter)
                Agent->>Proxy: TLS ClientHello (Verify SNI Matches CONNECT Host)
                Proxy->>Up: Open Blind TLS Tunnel (No MITM — Preserves Cert Pinning)
                Agent->>Up: End-to-End Encrypted TLS Request Bytes (Metered)
                Up-->>Agent: End-to-End Encrypted TLS Response Bytes (Metered)
                Proxy--)Audit: Async Tunnel Metadata Row (host, bytes, duration)
            else Credential-Injected OR L7-Filtered Host
                Note over Agent,Proxy: Enters Selective TLS MITM with Ephemeral In-Memory ECDSA P-256 CA (See Diagram 5B)
            end
        end
    end
```

---

## 5B. Selective TLS MITM, Sentinel Token Substitution & Exfiltration Guard

Inside Selective TLS MITM for hosts bound to a **Credential Profile** (such as `api.anthropic.com`) or L7 read-only policy (`rest_read_only` / `git_read_only`).

```mermaid
sequenceDiagram
    autonumber
    participant Agent as Micro Agent CLI<br/>(Holds ma_sec_* Sentinel Only)
    participant Proxy as Runtime: Credential Proxy<br/>(Ephemeral ECDSA P-256 CA)
    participant Creds as Runtime: Credential Profiles<br/>& SecretProvider
    participant Up as Remote HTTPS API<br/>(LLM or Read-Only VCS)
    participant Audit as ObservabilityService<br/>(audit_YYYY-Www.db +<br/>Object Store JSONL)

    Agent->>Proxy: TLS ClientHello (Trusts /etc/micro-agents/proxy-ca.pem)
    Proxy-->>Agent: ServerHello Signed by Ephemeral Per-Sandbox In-Memory CA
    Agent->>Proxy: Decrypted HTTP Request (e.g., POST /v1/messages,<br/>Header: x-api-key: ma_sec_{sentinel})

    Proxy->>Proxy: Scan Headers / Body / Query for ANY ma_sec_* Sentinel Token

    alt Sentinel Token Sent to Unauthorized Host
        Proxy-->>Agent: HTTP 403 Forbidden (Exfiltration Blocked)
        Proxy--)Audit: Emit High-Severity sentinel_exfiltration Alert + Audit Row
        Note over Proxy: Default: block_and_flag (continue run).<br/>Opt-in high-security Flow: terminate_sandbox immediately.
    else Host Authorized for Credential Profile / L7 Policy
        Proxy->>Proxy: Enforce Optional L7 Read-Only Profile:<br/>- rest_read_only: GET / HEAD only<br/>- git_read_only: git-upload-pack only, repo-scoped
        Proxy->>Creds: Resolve Real Secret for Bound Credential Profile<br/>(secrets.enc / env / LoadCredential / Minted App Token)
        Creds-->>Proxy: Real Secret (Host Memory Only)
        Proxy->>Proxy: Substitute ma_sec_* -> Real Secret (Host-Locked)
        Proxy->>Up: Upstream TLS Request with Real Secret
        Up-->>Proxy: Zero-Buffer SSE / HTTP2 Response Stream
        Proxy-->>Agent: Stream Response Directly (Zero Buffering)<br/>Passive SSE Observer Extracts LLM Token Usage Fallback
        Proxy--)Audit: Async Secret-Redacted Audit Row (audit_YYYY-Www.db + JSONL)<br/>+ Live Ring Buffer & LLM Usage Metrics
    end
```

---

## Egress & Security Controls Reference

| Control | Glossary Term | V1 Enforcement |
| --- | --- | --- |
| Zero-NIC network boundary | **Sandbox**, **Guest Supervisor** | No `virtio-net` device; raw TCP/UDP/ICMP/DNS have no route out of the MicroVM. All permitted traffic traverses `vsock` Port `5002` ([ADR-0006](../../adr/0006-vsock-egress-and-host-credential-proxy.md)). |
| Selective TLS MITM | **Credential Proxy**, **Egress Policy** | Ephemeral in-memory ECDSA P-256 CA (`< 0.2 ms`, never written to disk) terminates TLS *only* on credential-injected or L7-filtered hosts; plain allowlisted domains use SNI-verified blind `CONNECT` ([ADR-0006](../../adr/0006-vsock-egress-and-host-credential-proxy.md)). |
| Host-locked secret swap | **Secret**, **Credential Profile**, **Sentinel Token** | `ma_sec_*` tokens are substituted only for their exact bound host(s) over HTTPS; sending a **Sentinel Token** elsewhere triggers `block_and_flag` (`403` + alert) or opt-in `terminate_sandbox` ([ADR-0006](../../adr/0006-vsock-egress-and-host-credential-proxy.md)). |
| Non-blocking audit & privacy | **Artifact**, **Observability** | Audit rows flush over bounded MPSC channels to weekly `telemetry/audit_YYYY-Www.db` (`30d` TTL, O(1) `unlink()`) + per-**Invocation** JSONL **Artifact**; raw LLM prompts/completions are never captured ([ADR-0006](../../adr/0006-vsock-egress-and-host-credential-proxy.md), [ADR-0008](../../adr/0008-time-partitioned-sqlite-telemetry-and-observability-engine.md)). |
