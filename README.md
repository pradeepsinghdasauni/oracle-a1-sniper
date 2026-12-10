# Oracle A1 Sniper (Always Free, Mumbai)

A GitHub Actions job that keeps trying to create your Oracle Always Free
ARM instance until Mumbai has capacity, then emails you. Your MacBook
does not need to stay awake.

It creates **exactly one** instance, and nothing else:

| Setting | Value |
|---|---|
| Name | `linux-vm` |
| Shape | `VM.Standard.A1.Flex`, **2 OCPU / 12 GB** (Always Free) |
| Image | Canonical Ubuntu 24.04 Minimal aarch64 (latest compatible) |
| Boot volume | 50 GB |
| Region / AD | Mumbai `ap-mumbai-1`, AD-1 |
| Network | Existing VCN `windows-pc-vcn`, subnet `linux-vm-subnet`, public IPv4 |
| SSH key | Your public key, from a GitHub secret |

No smaller fallback, no other shape, no pay-as-you-go. If `linux-vm`
already exists, every run is a harmless no-op.

How it runs: GitHub starts the workflow every 15 minutes. Each run
retries inside a ~13-minute window, one launch attempt roughly every
90 seconds. "Out of capacity" just means wait and try again. If Oracle
rate-limits (HTTP 429), it backs off 5 minutes instead of hammering.
When a launch is accepted it waits until the instance is truly
`RUNNING` (provisioning can fail silently; if it does, retrying
resumes), then prints the public IP and emails you if SMTP secrets
are set.

---

## One-time setup (about 10 minutes)

### 1. Create the GitHub repo

1. On github.com, click **+** (top right) → **New repository**.
2. Name: `oracle-a1-sniper`. Visibility: **Public**
   (public repos get unlimited free Actions minutes; a private repo's
   2,000 free minutes/month would run out in days at this pace).
   The code is public, your secrets are not — see Security below.
3. Do **not** add a README/.gitignore from GitHub's form (this folder
   already has them). Click **Create repository**.
4. Push this folder to it:

   ```bash
   cd oracle-a1-sniper
   git init
   git add .
   git commit -m "Oracle A1 capacity sniper"
   git branch -M main
   git remote add origin https://github.com/<your-username>/oracle-a1-sniper.git
   git push -u origin main
   ```

### 2. Create an Oracle API signing key

This is how the script logs in to Oracle — no password, no MFA prompt.

1. Sign in at cloud.oracle.com (region **Mumbai**).
2. Click your **profile icon** (top right) → **My profile**.
3. Left menu: **API keys** → **Add API key**.
4. Choose **Generate API key pair** → **Download private key**
   (saves a `.pem` file) → click **Add**.
5. Oracle shows a **Configuration file preview**. Keep that tab open;
   you need three values from it in the next step:
   `user=...`, `fingerprint=...`, `tenancy=...`.

> The downloaded `.pem` private key is shown only once. Treat it like
> a password: it goes **only** into the GitHub secret below — never
> into chat, email, or this repo.

### 3. Add GitHub Actions secrets

In your new repo: **Settings → Secrets and variables → Actions →
New repository secret**. Add each of these, one by one, with the
exact names:

**Required**

| Secret name | Value |
|---|---|
| `OCI_USER_OCID` | `user=` value from the Oracle config preview (`ocid1.user.…`) |
| `OCI_TENANCY_OCID` | `tenancy=` value from the preview (`ocid1.tenancy.…`) |
| `OCI_FINGERPRINT` | `fingerprint=` value from the preview (`aa:bb:cc:…`) |
| `OCI_PRIVATE_KEY_PEM` | Full contents of the downloaded `.pem` file, including the `-----BEGIN…` and `-----END…` lines |
| `SSH_PUBLIC_KEY` | Your SSH **public** key (one line, starts `ssh-ed25519` or `ssh-rsa`). Use the public half of the key pair whose private half is on your MacBook. If you need a new pair: `ssh-keygen -t ed25519 -f ~/.ssh/oracle_linux_vm`, then paste the contents of `~/.ssh/oracle_linux_vm.pub`. Never paste the private key here. |

**Optional**

| Secret name | Value |
|---|---|
| `OCI_COMPARTMENT_OCID` | Only if `linux-vm` should live outside the root compartment. Leave unset normally. |
| `SMTP_HOST` | e.g. `smtp.gmail.com` (for the success email) |
| `SMTP_PORT` | `587` |
| `SMTP_USERNAME` | Your Gmail address |
| `SMTP_PASSWORD` | A Gmail **App Password** (Google Account → Security → App passwords), not your normal password |
| `EMAIL_FROM` | Optional; defaults to `SMTP_USERNAME` |
| `EMAIL_TO` | Where the success email goes, e.g. your Gmail |

Without the SMTP secrets everything still works; you just check the
Actions log / Oracle console instead of getting an email.

### 4. Enable Actions and test once

1. Open the repo's **Actions** tab. If GitHub asks, click
   **I understand my workflows, go ahead and enable them**.
2. Click **Oracle A1 Sniper** (left) → **Run workflow** →
   tick **Dry run only** → **Run workflow**.
   A green run ending in `DRY RUN OK` means your secrets are present
   and well-formed. (Dry run makes no Oracle calls.)
3. Run it once more **without** dry run. Expect log lines like:

   ```text
   Attempt 1: launching VM.Standard.A1.Flex 2 OCPU / 12 GB in ...-AD-1 ...
   Out of capacity in ...-AD-1. Waiting 90s before next attempt.
   ```

   That is the normal, healthy outcome while Mumbai is full. The
   schedule now repeats this every 15 minutes, day and night.

### 5. When it succeeds

You get the email (if SMTP is set) and the run log ends with:

```text
SUCCESS: linux-vm is RUNNING.
Public IP: <your-ip>
SSH: ssh -i <your-private-key> ubuntu@<your-ip>
```

Then, one last manual step — **disable the workflow** (the script
cannot switch itself off without extra token permissions, and it
doesn't need to: it no-ops while `linux-vm` exists, so leaving it on
for a few hours is safe, just pointless):

**Repo → Actions → Oracle A1 Sniper → `…` (top right) →
Disable workflow.**

SSH in from your MacBook terminal with the private key matching
`SSH_PUBLIC_KEY`, user `ubuntu`.

---

## Security

- The Oracle private key (`.pem`) goes **only** into the
  `OCI_PRIVATE_KEY_PEM` GitHub secret. Never commit it, never paste it
  in chat. `.gitignore` blocks `*.pem`/`*.key`/`.env` as a backstop,
  but don't rely on it — check `git status` before every push.
- GitHub encrypts Actions secrets and never shows them again after
  saving; they are not exposed to forks or pull requests. The public
  repo only exposes this code, which contains no credentials.
- This API key can manage your whole Oracle tenancy. If it ever leaks,
  delete it immediately: Oracle console → profile → My profile →
  API keys → delete that key, then create a fresh one.
- After success, you can delete the GitHub secrets and disable the
  workflow; the instance keeps running without them.

## Pace, 429s, and GitHub schedule caveats

- One attempt every ~90 seconds is deliberately polite. Oracle
  rate-limits tenants that retry too fast (HTTP 429
  `TooManyRequests`); on a 429 this script backs off 5 minutes.
  Faster retrying does not meaningfully improve your odds and risks
  a longer lockout.
- GitHub's scheduler is best-effort: runs can start several minutes
  late (occasionally be skipped) at busy times. The 13-minute retry
  window inside each 15-minute slot absorbs most of that.
- GitHub disables scheduled workflows in public repos after ~60 days
  with no repo activity. If this runs for months, push a trivial
  commit now and then, or check the Actions tab occasionally.
- Capacity can take hours to days to appear in Mumbai. Most runs
  ending with "capacity still unavailable" is expected, not a failure.

## Troubleshooting

| Log message | Meaning / fix |
|---|---|
| `missing required env var: …` | That secret isn't set (exact name matters). Settings → Secrets and variables → Actions. |
| `Subnet 'linux-vm-subnet' not found` | The subnet doesn't exist in that compartment, or the name differs. The log lists visible subnet names. Create/fix it in the Oracle console (VCN `windows-pc-vcn`), or set `OCI_COMPARTMENT_OCID`. |
| `No Canonical Ubuntu 24.04 Minimal aarch64 image found` | Image naming changed; check Compute → Images in the console and adjust `IMAGE_NAME_MUST_CONTAIN` in the script. |
| `Oracle rejected the launch (status=401/403…)` | API key problem: wrong fingerprint/OCIDs, or the key was deleted in Oracle. Recreate the key and update the secrets. |
| `LimitExceeded` | Your tenancy limit for A1 cores/memory is already used (e.g. another A1 instance exists). The script refuses to work around limits. |
| Dry run OK but real run errors immediately | Read the first `ERROR:` line; it names the cause. Non-capacity errors stop the run on purpose instead of looping. |

## Files

- `oracle_a1_sniper.py` — the retry script (`--dry-run` validates only).
- `.github/workflows/oracle-a1-sniper.yml` — schedule + manual trigger.
- `requirements.txt` — official Oracle `oci` SDK.
- `.gitignore` — keeps keys/`.env` out of git.
