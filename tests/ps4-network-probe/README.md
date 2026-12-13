# PS4 9.00 network-flag probe

This is a temporary, experimental test harness for a jailbroken PS4 running
firmware 9.00 and ps4debug-NG 1.3.

It targets registry key `0x14190600`, documented by PS4 Developer Wiki as
`SCE_REGMGR_ENT_KEY_NET_COMMON_net_flag`. That name makes it a plausible
candidate, but does **not** prove that it is the same setting as the PS4 UI
checkbox **Settings → Network → Connect to the Internet**.

## Safety behavior

- The helper executes inside the existing `SceShellUI` process by using
  ps4debug-NG's RPC and ELF-RPC commands.
- It reads the current value and refuses to write unless the value is exactly
  1. It only attempts a temporary `1 → 0 → 1` round-trip. If the initial
  value is 0, it skips the test rather than turning Internet on.
- It temporarily writes 0, reads it back, and holds it for at most five
  seconds.
- It then attempts to restore the exact original value up to five times and
  verifies the final value.
- The write, delay, and restoration execute inside the PS4 process; Python
  does not send a second command to restore the setting after connectivity is
  interrupted.

This protects against losing the Ubuntu-to-PS4 debugger connection during the
short test. It cannot protect against the PS4 shutting down or the
`SceShellUI` process being terminated while the helper is running.

## Build

The GitHub Actions workflow **PS4 network flag probe** builds the helper using
the PS4 Payload SDK. No local SDK or Docker installation is required.

## Run

Extract the Actions artifact `ps4-network-probe`, then run:

```bash
python3 ps4_netflag_probe.py --ip 192.168.50.211
```

The script requires you to type `TEST` before it makes the temporary change.

## Interpreting the result

A verified registry round-trip means the candidate value changed and was
restored. It does not, by itself, prove that this key controls the PS4's master
Internet switch or that the network service reacted to it. Watch the PS4 during
the test and check the actual **Connect to the Internet** checkbox afterward.
