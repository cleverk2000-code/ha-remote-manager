# HA Remote Manager

## Y700 deployment and diagnostic safety

Before an authorized Y700 APK installation, force-stop, or cold process test, use [the Fotoo accessibility guard](scripts/y700-fotoo-accessibility-guard.sh). Android's `AccessibilityManagerService.onHandleForceStop` removes accessibility services belonging to the force-stopped package from `enabled_accessibility_services`. Launching the app again does not restore that setting.

Required workflow:
1. Verify the physical Y700 hardware serial, model TB320FC, user 0, package and release signature. Snapshot the existing app settings and actual accessibility state before any stop/install.
2. Source the guard in the same shell as the verified ADB `sh_y` function; provide `Y700_EXPECTED_SERIAL`, then call `fotoo_guard_begin` before the operation.
3. Call `fotoo_guard_restore` in the existing cleanup (including error/interrupt), and explicitly before marking the operation successful. Preserve unrelated enabled accessibility services and the user's intentional disabled state; do not grant new access or change the default assistant. If a user explicitly changes the setting mid-task, respect that change instead of restoring.
4. Verify the service is active, the original voice/mic/motion/frame settings are intact, and the actual intended entry point works. Do not report an installation/diagnostic as complete if permission restoration or runtime verification fails.
5. Never re-run historical one-shot deployment workflows just to restore accessibility. Use a scoped, verified recovery instead.

The [guard unit tests](tests/test-y700-fotoo-accessibility-guard.sh) do not connect to a device. This procedure is required for future workflows; it is not an always-on permission re-enabler.
