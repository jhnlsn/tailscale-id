# Rolling out to an existing fleet

Use your existing access to install each peer as the intended login.
Keep an independent login available until you have tested a fresh connection
after logout or reboot. User services may stop when the user signs out.

1. Allow TCP 7843, SSH and the [app capability](../README.md#tagged-servers-and-policy-grants)
   for the intended devices and accounts.
2. On the admin laptop, run `./tsid install --policy --targets tag:server`.
3. On one destination, run `./tsid install --policy --shadow`. Inspect
   `tsid list` and `tsid authorized-keys "$(id -un)"`. Shadow mode collects
   grants without adding incoming keys.
4. Run `tsid install --policy` on that destination. Check `tsid doctor`
   and try a new login using the dedicated tsid identity. Make sure
   OpenSSH receives the connection. Tailscale SSH can intercept port 22.
5. Repeat in small batches. For unattended machines, confirm the user
   service stays active while logged out before relying on it for access.

## Backing out

Run `tsid uninstall` as the installed user. It removes the user service,
default state and tsid's sections of `authorized_keys` and `config`.
Other entries and open sessions remain intact.
