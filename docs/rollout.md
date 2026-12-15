# Rolling out to an existing fleet

The first install uses whatever access you already have: SSH, Tailscale SSH or
config management.

`AuthorizedKeysCommand` only adds keys, so your static `authorized_keys` keep
working and lockout risk is low. The bigger risk is granting more than you
meant to, which is what shadow mode is for.

1. **Policy.** Add the grant with the app capability and `tcp:7843`
   ([README](../README.md#tagged-servers-and-policy-grants)). Nothing changes
   yet.

2. **Admin laptops.** `install.sh --client --targets tag:server`. Keys are published, but nothing
   uses them yet.

3. **A canary server in shadow mode.** `install.sh --server --shadow`. The
   agent collects grants; sshd is untouched. Check that they are what you
   expect:

   ```sh
   sudo /usr/local/bin/tsid list
   sudo -u tsid /usr/local/bin/tsid authorized-keys john
   ```

4. **Turn the canary on.** `sudo /usr/local/bin/tsid install --server`. Keep
   your session open, then log in from another terminal with a key that is
   *not* in the static `authorized_keys`. Run `sudo /usr/local/bin/tsid doctor`.

5. **The rest of the fleet,** in batches by tag. The same one-liner works in
   Ansible, cloud-init, SSM or a shell loop.

6. **Cleanup (optional).**
   - Cut static `authorized_keys` down to one break-glass key.
   - Turn off Tailscale SSH: `tailscale set --ssh=false`. While it is on, it
     answers port 22 on the tailnet IP and sshd never sees the connection.
   - Remove the `ssh` rules from the policy file.

## Backing out

`sudo /usr/local/bin/tsid uninstall` removes tsid's sshd configuration,
reloads sshd and removes the service and state. Open sessions and static keys
are not touched.
