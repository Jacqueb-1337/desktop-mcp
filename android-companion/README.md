# Desktop MCP Android companion (development preview)

The companion is a native Android client of the existing Desktop MCP gateway. It uses the same JSON-RPC tool names, arguments, host IDs, command dispatch, retained results and target-side permission grants. It does not install a new Windows agent or connect directly to a PC.

## Build

JDK 17, Android SDK 35, Gradle 8.9:

    cd android-companion
    gradle :app:assembleDebug

APK: app/build/outputs/apk/debug/app-debug.apk. No signing material, controller tokens, private CA keys or personal gateway settings belong in source control. This branch is a preview, not a validated release.

## Private connection and authorization

The phone needs its own WireGuard peer on the **existing** Desktop MCP tunnel. Generate a new private key on the phone and register only its public key with the NAS administrator; never reuse a PC's WireGuard private key or address. Import the resulting restricted tunnel in the Android WireGuard app. The Android companion requires an active VPN and binds its HTTPS requests to that network. It does not itself manage VPN setup yet.

The existing desktop peers are intentionally permitted to reach only the agent listener. Do not expose the controller listener publicly or broaden the agent peer firewall. Add a separate firewall rule for the exact enrolled phone peer /32 to the new controller ingress port (default 19876) on the tunnel interface, with no other destinations. The existing loopback MCP endpoint stays private.

Run gateway/phone_controller.py on the NAS as a dedicated unprivileged controller service with:

- Explicit tunnel bind address, assigned phone peer IP, and a TLS certificate whose SAN matches the phone-facing authority.
- An independent random 256-bit controller token in a private owner-only file.
- Read access to the existing upstream bearer token and public CA through a separately provisioned private credential file.
- Explicit allowed paired host IDs. The gateway still enforces each host's policy and owner approval. Pairing and renaming are deliberately excluded from the phone preview.
- No access to agent signing keys, root helpers, or policy write permissions.

The new proxy forwards exact approved tool arguments to the existing loopback HTTPS MCP listener, using its existing authentication, and filters device listings by controller scope. Revoke the phone peer and stop the controller service if the phone is lost. Rotate the phone token independently. The proxy does not replace the gateway's authorization or grant access on its own. It is a sensitive service because it holds the upstream bearer; review and test before deployment.

Configure the app with the private HTTPS URL ending in /mcp, the controller token, and the matching public CA PEM. The preview keeps credentials in memory only and requires fresh sign-in after process restart. No trust-all TLS or public transport fallback.

## Implemented preview

- Device list with online/offline status.
- Windows quick actions for master volume, system status and on-screen messages.
- Owner permission requests with duration choices.
- Standard-user, SYSTEM and elevated-user execution contexts.
- Existing terminal open/list/run/read/close, with incremental output polling, and one-shot command results.
- Command entry supports the existing gateway's command size limit; terminal semantics are the existing MCP command-based persistent shell, not an interactive PTY emulator.

## Validation before deployment

Run from the repository root:

    python -m unittest discover -s gateway -p test_phone_controller.py
    cd android-companion
    gradle :app:assembleDebug

Then test TLS and the peer-specific firewall, denied host/capability, denied and approved owner prompts, revocation, result polling, session switching, terminal persistence and Linux/Windows capability differences on a disposable PC. Verify that ordinary desktop peers cannot reach the controller port, and the phone cannot reach the upstream bearer endpoint or other NAS services. Do not install the controller on production until these checks pass.
