# GoVault architecture

## Goal

GoVault is a native desktop client for Vaultwarden and Bitwarden on macOS, Windows and Linux. The NSGo desktop app and the headless `gv` CLI share a UI-independent Go core (`internal/vaultcore`) but have separate sign-ins and local caches.

## Non-goals

- **Mobile apps (iOS / Android)**: Official Bitwarden mobile apps are already native Swift/Kotlin + Rust SDK with deep OS AutoFill and Passkey integration. GoVault focuses on replacing the heavy Electron desktop client.
- **Browser extension replacement**: Official browser extensions remain the recommended tool for in-browser autofill; both connect to the same Vaultwarden server.
- **OS-level passkey provider**: GoVault preserves passkeys on vault items but does not register as a system provider.
- **Enterprise-only features**: Key Connector, Trusted Device Encryption, billing, directory connector, and Vaultwarden admin panel.
- **Embedded SQLite database**: Explicitly excluded to keep zero-CGO cross-compilation, minimal binary size, and zero plaintext on disk.

## Scope and Constraints

- **Servers**: Self-hosted Vaultwarden, Bitwarden Cloud and self-hosted Bitwarden.
- **Performance & efficiency**: Fast startup/search and minimal CPU and memory footprint.
- **Local unlock**: Master password, optional device-local app password or PIN, optional passwordless restart unlock backed by the OS credential store, Touch ID on macOS and Windows Hello on Windows. Hello falls back to session-only unlock if persistent protection is unavailable.
- **Storage**: No SQLite database; atomic encrypted JSON snapshots on disk and in-memory search.
- **Authentication**: Email + master password and browser-based OAuth2 + PKCE (`S256`) SSO (via a `http://localhost:8065..8070` loopback callback, requiring Vaultwarden 1.37.4+ or Bitwarden Cloud/Self-hosted for desktop, followed by master password unlock for accounts with a master password; Key Connector and Trusted Device Encryption are not supported yet), plus two-step login with an authenticator app (provider `0`), email codes (provider `1`) or a YubiKey OTP (provider `3`, the 44-character modhex code the key types, checked for shape before it is sent) and an optional remembered device. When several are offered, the default follows Bitwarden's priority: YubiKey, then authenticator, then email. Other providers (WebAuthn, Duo) show a clear unsupported message. Bitwarden's new device verification is supported too: an account without two-step login signing in from a device the server does not know is asked for a code emailed to it, with Resend Code (`api.NewDeviceVerificationRequiredError`, `newDeviceOtp`).
- **Vault scope**: Personal and organization items: logins, secure notes, cards, identities, SSH keys, bank accounts, driver’s licenses and passports. Supports folders, collections, attachments, Archive, Trash, TOTP, password and username generation, backups and an optional read-only SSH agent. Bitwarden Send is not supported.
- **Sensitive clipboard**: macOS concealed and transient markers, Windows history and cloud exclusions, and the Linux password-manager hint discourage storage by clipboard managers that honor them.
- **Window access**: An optional global shortcut shows or hides the main window. `Cmd/Ctrl+F` focuses search; there is no separate Quick Access panel.
- **UI framework**: NSGo (`nsgo.dev`) native-view engine, kept strictly isolated from `vaultcore` so the core remains reusable across any UI layer.

### Engineering Resource Targets

- Cold start to unlock screen: `< 300 ms` on Apple Silicon macOS.
- Idle tray-resident memory (locked / window closed): `< 30 MB` physical footprint on macOS (`footprint` / Activity Monitor Memory) / RSS on Linux (note: macOS `ps` RSS includes shared AppKit/system framework mappings).
- Active unlocked window memory (1,000–3,000 ciphers): `< 70 MB` physical footprint on macOS / RSS on Linux (excluding transient Argon2id spike, which is reclaimed).
- Idle CPU usage (window hidden or static): `~0.0%` (zero background UI timers).

## Design

### 1. High-Level Layered Architecture

Strict separation ensures `vaultcore` has **zero imports** of `nsgo` or any GUI package:

```text
+-------------------------------------------------------------------+
|  cmd/govault  (NSGo Desktop App Shell)                            |
|  - Optional menu bar icon, Main Window, in-app updates            |
|  - Signals & Views (Unlock, Vault SplitView, Editor, Generator)   |
|  - Adapters: BiometricSecretStore (core.Secrets),                  |
|              ClipboardAdapter (with concealed/auto-clear),        |
|              Notification/Lifecycle hooks                         |
+-------------------------------+-----------------------------------+
                                | Go interfaces & domain structs
                                v
+-------------------------------------------------------------------+
|  internal/vaultcore  (Pure Go, Zero CGO, Zero UI Dependencies)    |
|  - crypto/     : KDF (PBKDF2, Argon2id), HKDF, AES-256-CBC-HMAC,  |
|                  RSA-OAEP, EncString parser/encoder, zeroize      |
|  - api/        : Prelogin, OAuth2 token + refresh, /api/sync,     |
|                  cipher/folder CRUD, revision-date, icons         |
|  - realtime/   : SignalR/MessagePack WebSocket (/notifications/hub)|
|  - store/      : Store interface + atomic encrypted JSON file     |
|  - state/      : Lock/Unlock state machine, in-memory decrypted   |
|                  vault, search, snapshot publication              |
|  - totp/       : RFC 6238 / otpauth:// URI parser & generator     |
|  - gen/        : CSPRNG password & EFF-style passphrase generator |
+-------------------------------------------------------------------+
```

### 2. Cryptography and Key Hierarchy (`internal/vaultcore/crypto`)

Follows the Bitwarden/Vaultwarden cryptographic specification (see [`vaultcore-spec.md`](vaultcore-spec.md) for full details and verified test vectors):

1. **Prelogin**: `POST /identity/accounts/prelogin` returns KDF type (`0` = PBKDF2-SHA256, `1` = Argon2id) and parameters.
2. **Master Key Derivation**:
   - For password sign-in, normalize the email (`strings.ToLower(strings.TrimSpace(email))`). When unlocking a saved snapshot, use the server-provided `KDFSalt` verbatim if present, otherwise the normalized email.
   - `PBKDF2`: `PBKDF2-HMAC-SHA256(password, email, iterations, 32)`.
   - `Argon2id`: `Argon2id(password, SHA256(email), time=iterations, memory=kdfMemory*1024 KiB, threads=kdfParallelism, keyLen=32)`.
   - **Memory reclamation**: After Argon2id completes and sensitive temporary buffers are zeroed, call `debug.FreeOSMemory()` so the working set is returned to the OS promptly.
3. **Master Password Hash (for login only)**:
   - `Base64(PBKDF2-HMAC-SHA256(masterKey, password, 1, 32))` sent to `/identity/connect/token`.
4. **Stretched Master Key**:
   - `encKey = HKDF-Expand(SHA256, masterKey, "enc", 32)` (no HKDF-Extract)
   - `macKey = HKDF-Expand(SHA256, masterKey, "mac", 32)`
5. **Protected Symmetric User Key**:
   - Server returns `Key` (EncString) in token/sync response; decrypting yields the 64-byte **User Key** (`userEncKey` 32B + `userMacKey` 32B).
   - **Invariant**: Never store the raw master password on disk or in Keychain. Touch ID enrollment stores the User Key separately from the saved sign-in.
6. **CipherString (`EncString`) & Per-Cipher Key**:
   - Standard Type 2 (`AesCbc256_HmacSha256_B64`): verify HMAC-SHA256 (`MAC(iv || ct, macKey)`) in constant time before AES-256-CBC decryption.
   - If a cipher has a non-empty `cipher.key`, unwrap that 64-byte per-cipher symmetric key first and use it to decrypt the cipher's fields.
   - **Organizations**: `profile.privateKey` (Type 2, PKCS#8) is decrypted with the User Key, then each enabled `organization.key` (RSA-OAEP Types 3–6, SHA-256 or SHA-1) is unwrapped into a 64-byte org key held only in memory. Org ciphers and collection names decrypt with that key (per-cipher keys are wrapped with it), and edits re-encrypt with it while keeping `organizationId` and `collectionIds`.
7. **Memory Hygiene**:
   - Overwrite sensitive `[]byte` key material on lock, logout, sleep, and session timeout.

### 3. macOS Touch ID Unlock & Lock Lifecycle

1. **Enrollment (opt-in in Settings after master-password unlock)**:
   - Check `cx.BiometricAvailability` returns `core.BiometricFingerprint` (Touch ID) or `core.BiometricFace`.
   - Prompt once with `cx.AuthenticateBiometric("Enable Touch ID for GoVault", ...)`.
   - On success, `BiometricSecretStore` stores the 64-byte User Key under `userkey:<accountID>` using one of the two paths below.
2. **Unlock Flow**:
   - Read the biometric key off the UI goroutine. The hardware-bound path authenticates during the read; the fallback uses `AuthenticateBiometric` first. Unlock the encrypted snapshot with the recovered key.
   - If Touch ID fails, cancels, or is unavailable, seamlessly fall back to Master Password input.
3. **Keychain Enforcement Note (Verified)**:
   - With an empty access group, NSGo’s `core.Secrets` uses the login Keychain. This path does not enforce `biometryCurrentSet`; GoVault gates access at the app level with `LAContext`.
   - **Hardware-enforced key with fallback (`cmd/govault/biokeychain*.go`)**: `BiometricSecretStore` wraps `core.Secrets` and handles only `userkey:<accountID>`. On save it first tries the Data Protection Keychain (`kSecUseDataProtectionKeychain`) with a `SecAccessControl` of `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` + `kSecAccessControlBiometryCurrentSet`, through `purego` and `Security.framework`. If that succeeds the login Keychain copy is deleted and unlock reads the item directly, so macOS shows its own Touch ID prompt and GoVault skips `LAContext` (no double prompt). If macOS answers `errSecMissingEntitlement` (`-34018`) or the access control cannot be created, the key goes to the login Keychain and unlock keeps the `LAContext` gate. Delete clears both stores. Settings → Security shows which protection is active.
   - **Verified behavior** (macOS 27.2.1, arm64, `SecAccessControlCreateWithFlags` succeeds in every case):

     | Binary | `SecItemAdd` (Data Protection + biometry) | `SecItemCopyMatching` | `SecItemDelete` |
     |---|---|---|---|
     | Ad-hoc (Go linker signature) | `-34018` | `-25300` | `-34018` |
     | Developer ID Application + hardened runtime, no profile | `-34018` | `-25300` | `-34018` |
     | Developer ID + `keychain-access-groups` entitlement, no profile | process killed by AMFI ("restricted entitlements") | — | — |

     The login Keychain round trip through the same bindings succeeds for both binaries. The hardware path therefore needs a build with an embedded provisioning profile that grants `keychain-access-groups` (for example a Mac App Store or profile-signed build). Current Developer ID releases use the app-gated login Keychain path, and the code switches to the hardware path automatically when the entitlement is present. Rerun the probe with `GOVAULT_KEYCHAIN_PROBE=1 go test -run Probe -v ./cmd/govault`, or build it with `go test -c` and sign it first.
4. **Lock Triggers**:
   - Manual lock (`Cmd+L` / menu bar), configurable idle timeout (default 15 minutes), and, on macOS, system sleep or screen lock (`NSWorkspaceWillSleepNotification` and `com.apple.screenIsLocked`, observed via `purego/objc`; on by default, toggle in Settings).
   - Lock ends the session, zeroes the active User Key and organization keys, drops references to decrypted items, clears the UI, stops TOTP and releases Secure Event Input. Go strings cannot be reliably overwritten.

### 4. Storage, Sync, and Real-Time Updates

1. **Local storage**:
   - **Vault snapshot**: `vault_<accountID>.enc.json` in the data directory contains the encrypted `/api/sync` payload and readable metadata such as server URL, email, KDF parameters and sync time. `store.FileStore` uses `privatefile` for same-directory atomic replacement (0600 on Unix, user-only DACL on Windows).
   - **Credentials**: The OS credential store holds sign-in secrets separately from the snapshot. Biometric key storage depends on the platform and enrollment.
   - **Preferences (`cx.Storage()`)**: Non-sensitive UI settings via `core.NewPersisted`.
   - **Favicons**: The optional icon service uses bounded workers and an in-memory cache. Disk entries are scoped by account and use keyed names rather than plaintext domains. No account ID means memory-only caching.
2. **Sync Flow**:
   - Unlock decrypts the cached vault before a network refresh, so reads work offline.
   - In background: call `GET /api/accounts/revision-date`; only fetch full `GET /api/sync` if the server revision date is newer (or on manual sync `Cmd+R`).
   - Access tokens refresh via `POST /identity/connect/token`. `state/service_sync.go` serializes snapshot writes and rejects stale sync results. If a server change succeeds but local persistence fails, memory still reflects the change and the caller receives a `LocalCopyError`.
3. **Real-Time Push (`internal/vaultcore/realtime`)**:
   - Connects to `wss://<host>/notifications/hub?access_token=<token>` using SignalR handshake + varint-framed MessagePack (matching Vaultwarden `src/api/notifications.rs`).
   - Handles cipher/folder/vault sync triggers and `LogOut` pushes with exponential backoff reconnect.

### 5. UI/UX & Resource-Efficiency Design (`cmd/govault`)

See [`ui-and-state-machine.md`](ui-and-state-machine.md) for complete wireframes, state machines, keyboard shortcuts, and NSGo signal wiring:

- **Main Window (`desktop.OpenWindow`)**: resizable 3-pane layout (sidebar, virtualized item list, detail/editor) with draggable dividers whose widths persist. The sidebar shows categories, folders and, when the vault has any, a collapsible Collections section.
- **Optional menu bar icon (`desktop.NewTray`)**: on by default; closing the main window keeps the app alive in the menu bar. With the icon off, the Dock icon stays visible; menu-bar-only mode uses `desktop.SetDockVisible(false)`.
- **In-app updates**: NSGo checks the GitHub release's Ed25519-signed `nsgo-update.yaml` automatically. It verifies the selected package against the manifest and offers to install it where the installation permits self-updates.
- **Secret copies**: NSGo marks sensitive text on Windows (monitor, history and cloud exclusions) and Linux (`x-kde-passwordManagerHint=secret`) and checks the clipboard sequence or provider before expiry. Windows also checks the text synchronously at quit. On macOS, `clipboard_darwin.go` publishes the text and both `org.nspasteboard.ConcealedType` and `org.nspasteboard.TransientType` in one host-only item, then checks `NSPasteboard.changeCount` before clearing on expiry or quit. NSGo 0.7 sets the same markers separately and has no synchronous quit clear.
- **CPU & Memory Safeguards**: Visibility-gated 1s TOTP ticker (stopped when hidden/locked/non-TOTP), single `time.AfterFunc` idle lock timer, and `debug.FreeOSMemory()` post-Argon2id.

### 6. Repository layout (selected files)

```text
govault/
├── go.mod
├── docs/
│   ├── architecture.md
│   ├── vaultcore-spec.md
│   ├── ui-and-state-machine.md
│   └── research/
│       └── official-client-and-protocol.md
├── cmd/
│   ├── govault/
│   │   ├── nsgo.yaml           # NSGo build manifest (co-located with package main for `go tool nsgo build ./cmd/govault`)
│   │   ├── locales/            # UI message catalogs: en.yaml source, generated catalog_gen.go (see i18n.md)
│   │   ├── main.go
│   │   ├── app.go              # menu bar icon, window lifecycle, updates
│   │   ├── adapters.go         # clipboard, snapshot discovery and offline verification
│   │   ├── clipboard_darwin.go # concealed NSPasteboard helper (purego/objc)
│   │   ├── secureinput_darwin.go # Secure Event Input release (purego)
│   │   ├── sleeplock_darwin.go # sleep/screen-lock observers (purego/objc)
│   │   └── ui/                 # Login/2FA, Lock, Vault, Editor, Generator, Settings, favicons
│   └── gv/                     # bw-compatible CLI (see cli-design.md)
└── internal/
    ├── cli/                    # gv commands, parsing, prompts and bw-shaped output
    ├── fakeserver/             # Bitwarden-compatible test server
    └── vaultcore/
        ├── crypto/             # KDF, HKDF, EncString, AES-CBC-HMAC, RSA, zeroize
        ├── api/                # HTTP client, auth, sync, cipher/folder endpoints
        ├── realtime/           # SignalR MessagePack WebSocket client
        ├── store/              # Store interface + atomic encrypted JSON store
        ├── state/              # service, auth, unlock, sync, cipher operations and search
        ├── totp/               # RFC 6238 TOTP
        ├── gen/                # Password & passphrase generator, fingerprint phrases
        ├── profile/            # gv's multi-process sign-in, sessions and cache
        ├── keyring/            # OS credential stores
        ├── uuid/               # random device, profile and backup IDs
        └── privatefile/        # user-only files and atomic writes
```

## Acceptance Criteria

- [ ] `vaultcore` compiles with `CGO_ENABLED=0` and passes all 10 unit test vector suites in [`vaultcore-spec.md`](vaultcore-spec.md).
- [ ] Integration test against a local Vaultwarden instance succeeds for email+password login, `/api/sync`, cipher create/edit/soft-delete/restore, folder CRUD, and WebSocket push update.
- [ ] On macOS, Touch ID unlocks the vault without re-entering the master password, and locking clears decrypted keys/ciphers from memory.
- [ ] On macOS, copied secrets carry `org.nspasteboard.ConcealedType` and `org.nspasteboard.TransientType` pasteboard markers and auto-clear after the configured timeout.
- [ ] Resource targets verified on macOS: idle tray memory `< 30 MB` physical footprint (RSS on Linux), active window `< 70 MB` physical footprint (RSS on Linux), idle CPU `~0%`.
- [ ] Verify desktop packages for macOS, Windows and Linux on their target systems (see [releasing](releasing.md)).

## Risks

- **NSGo API churn & Linux desktop parity**: NSGo is pre-1.0; tray behavior on Linux (especially Wayland) may have edge cases. *Mitigation*: Isolate all NSGo calls in `cmd/govault`, keep `vaultcore` 100% decoupled, and validate X11/Wayland behavior early.
- **Cryptography correctness bugs**: Subtle mistakes in MAC verification, padding, or key stretching can corrupt vault items on write. *Mitigation*: Test against official Bitwarden SDK test vectors and run write tests against a throwaway local Vaultwarden Docker instance first.
- **Keychain vs hardware-enforced Touch ID**: Without `SecAccessControl`, another process running as the same user with Keychain access could read the login Keychain item. *Mitigation*: `BiometricSecretStore` uses a `SecAccessControl` (`biometryCurrentSet`) item in the Data Protection Keychain whenever the build is entitled to it, and Settings shows when the app-gated fallback is in use.
- **Argon2id memory retention**: Go's GC may retain 64 MiB after Argon2id unlock. *Mitigation*: Explicitly zero buffers and call `debug.FreeOSMemory()` post-derivation.

## Related Documents

- [`vaultcore` Interface, Protocol, and Test Vector Specification](vaultcore-spec.md)
- [UI Wireframes, State Machine, and NSGo Signal Architecture](ui-and-state-machine.md)
- [Official Bitwarden Desktop Client, Vaultwarden Protocol, and NSGo Research](research/official-client-and-protocol.md)
