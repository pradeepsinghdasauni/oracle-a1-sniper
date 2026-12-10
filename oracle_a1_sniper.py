#!/usr/bin/env python3
"""Oracle Always Free A1 capacity sniper.

Tries to create exactly one instance:
  linux-vm, VM.Standard.A1.Flex, 2 OCPU / 12 GB (Always Free),
  Canonical Ubuntu 24.04 Minimal aarch64, 200 GB boot volume,
  Mumbai (ap-mumbai-1) AD-1, existing subnet "linux-vm-subnet",
  public IPv4, SSH public key from env.

No smaller fallback, no other shape, no PAYG anything. If an instance
named linux-vm already exists (any non-terminated state), this is a
no-op success, so it is safe to leave the schedule on briefly after
success until the workflow is disabled by hand.

All credentials come from environment variables (GitHub Actions
secrets). Secret values are never printed.

Usage:
  python oracle_a1_sniper.py            # real run
  python oracle_a1_sniper.py --dry-run  # validate env/format only,
                                        # no Oracle API calls at all
"""

import argparse
import os
import re
import smtplib
import ssl
import sys
import time
from datetime import datetime, timezone
from email.message import EmailMessage

# ---- Locked target spec (Always Free only) -------------------------------
INSTANCE_NAME = "linux-vm"
SHAPE = "VM.Standard.A1.Flex"
OCPUS = 2
MEMORY_GBS = 12
BOOT_VOLUME_GBS = 200
REGION = "ap-mumbai-1"
VCN_NAME = "windows-pc-vcn"
SUBNET_NAME = "linux-vm-subnet"
IMAGE_OS = "Canonical Ubuntu"
IMAGE_OS_VERSION = "24.04"
# display_name must contain both of these (Minimal + ARM build)
IMAGE_NAME_MUST_CONTAIN = ("Minimal", "aarch64")

SUCCESS_MARKER = "INSTANCE_CREATED.txt"

REQUIRED_ENV = (
    "OCI_USER_OCID",
    "OCI_TENANCY_OCID",
    "OCI_FINGERPRINT",
    "OCI_PRIVATE_KEY_PEM",
    "SSH_PUBLIC_KEY",
)
OPTIONAL_ENV = (
    "OCI_REGION",            # defaults to ap-mumbai-1; anything else is refused
    "OCI_COMPARTMENT_OCID",  # defaults to the tenancy (root compartment)
    "RUN_WINDOW_MINUTES",    # default 13
    "RETRY_WAIT_SECONDS",    # default 90 (out-of-capacity pace)
    "RATE_LIMIT_WAIT_SECONDS",  # default 300 (429 backoff)
    # Optional success email; all of SMTP_HOST/USERNAME/PASSWORD/EMAIL_TO
    # must be present for an email to be attempted.
    "SMTP_HOST",
    "SMTP_PORT",             # default 587
    "SMTP_USERNAME",
    "SMTP_PASSWORD",
    "EMAIL_FROM",            # defaults to SMTP_USERNAME
    "EMAIL_TO",
)


def log(message):
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"[{stamp}] {message}", flush=True)


def env(name, default=""):
    return os.environ.get(name, default).strip()


def env_int(name, default):
    raw = env(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        log(f"WARNING: {name}={raw!r} is not an integer; using {default}.")
        return default


def normalize_pem(raw):
    """Accept a PEM pasted with real newlines or literal \\n escapes.

    Also tolerate a paste that lost its BEGIN/END lines: if what remains
    is only base64 body lines, re-wrap it as a PRIVATE KEY PEM. Anything
    else is returned unchanged so validation can reject it clearly.
    """
    pem = raw.strip()
    if "\\n" in pem and "\n" not in pem:
        pem = pem.replace("\\n", "\n")
    if "-----BEGIN" in pem:
        return pem
    body = "".join(
        line.strip() for line in pem.splitlines()
        if re.fullmatch(r"[A-Za-z0-9+/=]+", line.strip() or " ")
        and line.strip()
    )
    # A real RSA private-key body is well over 1000 base64 chars.
    if len(body) >= 1000 and len(body) % 4 == 0:
        lines = [body[i:i + 64] for i in range(0, len(body), 64)]
        return ("-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines)
                + "\n-----END PRIVATE KEY-----\n")
    return pem


def validate_env():
    """Return (config_dict, problems). Never includes secret values."""
    problems = []

    for name in REQUIRED_ENV:
        if not env(name):
            problems.append(f"missing required env var: {name}")

    region = env("OCI_REGION", REGION) or REGION
    if region != REGION:
        problems.append(
            f"OCI_REGION is {region!r}; this script is locked to {REGION} "
            "(Mumbai) and refuses to run anywhere else."
        )

    user_ocid = env("OCI_USER_OCID")
    if user_ocid and not user_ocid.startswith("ocid1.user."):
        problems.append("OCI_USER_OCID does not look like a user OCID "
                        "(expected it to start with 'ocid1.user.').")

    tenancy_ocid = env("OCI_TENANCY_OCID")
    if tenancy_ocid and not tenancy_ocid.startswith("ocid1.tenancy."):
        problems.append("OCI_TENANCY_OCID does not look like a tenancy OCID "
                        "(expected it to start with 'ocid1.tenancy.').")

    compartment_ocid = env("OCI_COMPARTMENT_OCID") or tenancy_ocid
    if compartment_ocid and not (
        compartment_ocid.startswith("ocid1.tenancy.")
        or compartment_ocid.startswith("ocid1.compartment.")
    ):
        problems.append("OCI_COMPARTMENT_OCID does not look like a "
                        "compartment/tenancy OCID.")

    fingerprint = env("OCI_FINGERPRINT")
    if fingerprint and not re.fullmatch(
        r"([0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2}", fingerprint
    ):
        problems.append("OCI_FINGERPRINT is not in the expected "
                        "aa:bb:cc:... colon-hex format from the Oracle "
                        "config preview.")

    pem = normalize_pem(env("OCI_PRIVATE_KEY_PEM"))
    if pem and not (
        "-----BEGIN" in pem and "PRIVATE KEY-----" in pem
        and "-----END" in pem
    ):
        problems.append("OCI_PRIVATE_KEY_PEM does not look like a PEM "
                        "private key (missing BEGIN/END PRIVATE KEY lines).")

    ssh_key = env("SSH_PUBLIC_KEY")
    if ssh_key and not ssh_key.startswith(
        ("ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-", "sk-ssh-")
    ):
        problems.append("SSH_PUBLIC_KEY does not look like an SSH public "
                        "key (expected it to start with ssh-ed25519, "
                        "ssh-rsa, or ecdsa-...). Paste the .pub contents, "
                        "not the private key.")

    config = {
        "user": user_ocid,
        "tenancy": tenancy_ocid,
        "fingerprint": fingerprint,
        "region": region,
        "key_content": pem,
    }
    settings = {
        "compartment_id": compartment_ocid,
        "ssh_public_key": ssh_key,
        "run_window_minutes": env_int("RUN_WINDOW_MINUTES", 13),
        "retry_wait_seconds": env_int("RETRY_WAIT_SECONDS", 90),
        "rate_limit_wait_seconds": env_int("RATE_LIMIT_WAIT_SECONDS", 300),
    }
    return config, settings, problems


def print_plan(settings):
    log("Target (locked): "
        f"{INSTANCE_NAME}, {SHAPE}, {OCPUS} OCPU / {MEMORY_GBS} GB, "
        f"{IMAGE_OS} {IMAGE_OS_VERSION} Minimal aarch64 (latest), "
        f"{BOOT_VOLUME_GBS} GB boot, {REGION} AD-1, "
        f"VCN {VCN_NAME} / subnet {SUBNET_NAME}, public IPv4.")
    log(f"Run window: {settings['run_window_minutes']} min; "
        f"out-of-capacity retry every ~{settings['retry_wait_seconds']}s; "
        f"429 backoff {settings['rate_limit_wait_seconds']}s.")


# ---- Oracle helpers (oci imported lazily so --dry-run needs no SDK) ------

def find_existing_instance(compute, compartment_id):
    """Return the non-terminated linux-vm instance, or None."""
    import oci

    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances,
        compartment_id=compartment_id,
        display_name=INSTANCE_NAME,
    ).data
    for inst in instances:
        if inst.lifecycle_state not in ("TERMINATED", "TERMINATING"):
            return inst
    return None


def discover_availability_domain(identity, tenancy_id):
    import oci

    ads = oci.pagination.list_call_get_all_results(
        identity.list_availability_domains, compartment_id=tenancy_id
    ).data
    if not ads:
        raise RuntimeError("No availability domains returned for tenancy.")
    for ad in ads:
        if ad.name.endswith("-AD-1"):
            return ad.name
    # Mumbai has a single AD; fall back to the first if naming differs.
    log(f"WARNING: no AD ending in -AD-1 among {[a.name for a in ads]}; "
        f"using {ads[0].name}.")
    return ads[0].name


def discover_subnet(network, compartment_id):
    import oci

    subnets = oci.pagination.list_call_get_all_results(
        network.list_subnets, compartment_id=compartment_id
    ).data
    matches = [s for s in subnets if s.display_name == SUBNET_NAME]
    if not matches:
        names = sorted({s.display_name for s in subnets})
        raise RuntimeError(
            f"Subnet {SUBNET_NAME!r} not found in compartment. "
            f"Subnets visible: {names}. Create it in the Oracle console "
            f"(VCN {VCN_NAME}) or fix the name; refusing to guess."
        )
    subnet = matches[0]
    # Sanity-check it lives in the expected VCN (best effort).
    try:
        vcn = network.get_vcn(subnet.vcn_id).data
        if vcn.display_name != VCN_NAME:
            log(f"WARNING: subnet {SUBNET_NAME} is in VCN "
                f"{vcn.display_name!r}, expected {VCN_NAME!r}. "
                "Continuing with the named subnet.")
    except Exception as exc:  # noqa: BLE001 - warning only
        log(f"WARNING: could not verify VCN for subnet ({exc}).")
    if subnet.prohibit_public_ip_on_vnic:
        raise RuntimeError(
            f"Subnet {SUBNET_NAME!r} prohibits public IPs on VNICs; "
            "a public IPv4 cannot be assigned there. Fix the subnet "
            "in the console first."
        )
    return subnet.id


def discover_image(compute, compartment_id):
    import oci

    images = oci.pagination.list_call_get_all_results(
        compute.list_images,
        compartment_id=compartment_id,
        operating_system=IMAGE_OS,
        operating_system_version=IMAGE_OS_VERSION,
        shape=SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data
    # Prefer the Minimal ARM build; Mumbai currently returns only the
    # regular Canonical Ubuntu 24.04 aarch64 images, so fall back to
    # the latest of those (same OS/version/arch, still Always Free).
    for image in images:
        name = image.display_name or ""
        if all(token in name for token in IMAGE_NAME_MUST_CONTAIN):
            log(f"Image: {name}")
            return image.id
    for image in images:
        name = image.display_name or ""
        if "aarch64" in name:
            log(f"Image (Minimal not offered, using regular): {name}")
            return image.id
    names = [i.display_name for i in images]
    raise RuntimeError(
        f"No {IMAGE_OS} {IMAGE_OS_VERSION} aarch64 image found "
        f"for shape {SHAPE}. Images returned: {names}"
    )


def get_public_ip(compute, network, compartment_id, instance_id):
    import oci

    attachments = oci.pagination.list_call_get_all_results(
        compute.list_vnic_attachments,
        compartment_id=compartment_id,
        instance_id=instance_id,
    ).data
    for att in attachments:
        if att.lifecycle_state != "ATTACHED":
            continue
        vnic = network.get_vnic(att.vnic_id).data
        if vnic.public_ip:
            return vnic.public_ip
    return None


def launch(compute, settings, ad_name, subnet_id, image_id):
    import oci
    from oci.core import models

    details = models.LaunchInstanceDetails(
        availability_domain=ad_name,
        compartment_id=settings["compartment_id"],
        display_name=INSTANCE_NAME,
        shape=SHAPE,
        shape_config=models.LaunchInstanceShapeConfigDetails(
            ocpus=float(OCPUS), memory_in_gbs=float(MEMORY_GBS)
        ),
        create_vnic_details=models.CreateVnicDetails(
            subnet_id=subnet_id,
            assign_public_ip=True,
            display_name=f"{INSTANCE_NAME}-vnic",
        ),
        source_details=models.InstanceSourceViaImageDetails(
            image_id=image_id,
            boot_volume_size_in_gbs=BOOT_VOLUME_GBS,
        ),
        metadata={"ssh_authorized_keys": settings["ssh_public_key"]},
        is_pv_encryption_in_transit_enabled=True,
    )
    return compute.launch_instance(details).data


def wait_until_running(compute, instance_id, timeout_seconds=900):
    """Poll until RUNNING. Returns True, or False if it died provisioning.

    Provisioning can fail silently (instance goes TERMINATED) when
    capacity vanishes mid-launch; caller then resumes retrying.
    """
    deadline = time.monotonic() + timeout_seconds
    last_state = None
    while time.monotonic() < deadline:
        inst = compute.get_instance(instance_id).data
        if inst.lifecycle_state != last_state:
            log(f"Instance state: {inst.lifecycle_state}")
            last_state = inst.lifecycle_state
        if inst.lifecycle_state == "RUNNING":
            return True
        if inst.lifecycle_state in ("TERMINATED", "TERMINATING"):
            log("Instance terminated during provisioning "
                "(capacity likely vanished). Will resume retrying.")
            return False
        time.sleep(20)
    log("Timed out waiting for RUNNING; treating as not-ready. "
        "Next scheduled run will see the existing instance and no-op "
        "if it comes up.")
    return False


def send_success_email(public_ip, instance_id):
    host = env("SMTP_HOST")
    username = env("SMTP_USERNAME")
    password = env("SMTP_PASSWORD")
    email_to = env("EMAIL_TO")
    if not (host and username and password and email_to):
        log("SMTP secrets not fully set; skipping success email "
            "(result is in this log).")
        return
    port = env_int("SMTP_PORT", 587)
    email_from = env("EMAIL_FROM") or username

    msg = EmailMessage()
    msg["Subject"] = "Oracle A1 created: linux-vm is RUNNING"
    msg["From"] = email_from
    msg["To"] = email_to
    msg.set_content(
        "Your Oracle Always Free A1 instance was created.\n\n"
        f"Name: {INSTANCE_NAME}\n"
        f"Shape: {SHAPE} ({OCPUS} OCPU / {MEMORY_GBS} GB)\n"
        f"Region: {REGION}\n"
        f"Public IP: {public_ip or '(check Oracle console)'}\n"
        f"Instance OCID: {instance_id}\n\n"
        "SSH from your MacBook terminal:\n"
        f"  ssh -i <your-private-key> ubuntu@{public_ip or '<public-ip>'}\n\n"
        "Now disable the GitHub workflow: repo > Actions > "
        "Oracle A1 Sniper > ... > Disable workflow.\n"
    )
    try:
        context = ssl.create_default_context()
        with smtplib.SMTP(host, port, timeout=30) as server:
            server.starttls(context=context)
            server.login(username, password)
            server.send_message(msg)
        log(f"Success email sent to {email_to}.")
    except Exception as exc:  # noqa: BLE001 - email must not fail the run
        log(f"WARNING: success email failed ({exc}). "
            "The instance itself is fine; see log above.")


def write_marker(instance_id, public_ip):
    try:
        with open(SUCCESS_MARKER, "w", encoding="utf-8") as fh:
            fh.write(f"instance={INSTANCE_NAME}\n")
            fh.write(f"instance_ocid={instance_id}\n")
            fh.write(f"public_ip={public_ip or ''}\n")
            fh.write(f"region={REGION}\n")
            fh.write(f"created_utc={datetime.now(timezone.utc).isoformat()}\n")
        log(f"Wrote {SUCCESS_MARKER}.")
    except OSError as exc:
        log(f"WARNING: could not write {SUCCESS_MARKER} ({exc}).")


def report_success(compute, network, settings, instance):
    public_ip = None
    # Public IP can lag a few seconds behind RUNNING.
    for _ in range(6):
        try:
            public_ip = get_public_ip(
                compute, network, settings["compartment_id"], instance.id
            )
        except Exception as exc:  # noqa: BLE001
            log(f"WARNING: public IP lookup failed ({exc}).")
            break
        if public_ip:
            break
        time.sleep(10)
    log("SUCCESS: linux-vm is RUNNING.")
    log(f"Public IP: {public_ip or '(not visible yet - check console)'}")
    log(f"SSH: ssh -i <your-private-key> ubuntu@{public_ip or '<public-ip>'}")
    write_marker(instance.id, public_ip)
    send_success_email(public_ip, instance.id)


def is_capacity_error(exc):
    text = f"{getattr(exc, 'code', '')} {getattr(exc, 'message', '')}".lower()
    return "out of capacity" in text or "out of host capacity" in text


def is_rate_limit_error(exc):
    return (
        getattr(exc, "status", None) == 429
        or "toomanyrequests" in str(getattr(exc, "code", "")).lower()
        or "too many requests" in str(getattr(exc, "message", "")).lower()
    )


def run(config, settings):
    try:
        import oci
    except ImportError:
        log("ERROR: the 'oci' SDK is not installed. "
            "Run: pip install -r requirements.txt")
        return 2

    oci.config.validate_config(config)
    identity = oci.identity.IdentityClient(config)
    compute = oci.core.ComputeClient(config)
    network = oci.core.VirtualNetworkClient(config)
    compartment_id = settings["compartment_id"]

    # Idempotency first: never create a duplicate.
    existing = find_existing_instance(compute, compartment_id)
    if existing is not None:
        log(f"Instance {INSTANCE_NAME} already exists "
            f"(state: {existing.lifecycle_state}). Nothing to do.")
        if existing.lifecycle_state == "RUNNING":
            report_success(compute, network, settings, existing)
        log("Reminder: disable the GitHub workflow now "
            "(Actions > Oracle A1 Sniper > ... > Disable workflow).")
        return 0

    ad_name = discover_availability_domain(identity, config["tenancy"])
    subnet_id = discover_subnet(network, compartment_id)
    image_id = discover_image(compute, compartment_id)
    log(f"Availability domain: {ad_name}")

    deadline = time.monotonic() + settings["run_window_minutes"] * 60
    attempt = 0
    while True:
        attempt += 1

        # Re-check before every launch so a parallel/manual creation
        # can never turn into a duplicate.
        existing = find_existing_instance(compute, compartment_id)
        if existing is not None:
            log(f"Instance {INSTANCE_NAME} appeared "
                f"(state: {existing.lifecycle_state}). Stopping.")
            if existing.lifecycle_state == "RUNNING":
                report_success(compute, network, settings, existing)
            return 0

        log(f"Attempt {attempt}: launching {SHAPE} "
            f"{OCPUS} OCPU / {MEMORY_GBS} GB in {ad_name} ...")
        try:
            instance = launch(compute, settings, ad_name, subnet_id, image_id)
        except oci.exceptions.ServiceError as exc:
            if is_rate_limit_error(exc):
                wait = settings["rate_limit_wait_seconds"]
                log(f"Rate limited by Oracle (429 TooManyRequests). "
                    f"Backing off {wait}s; not hammering.")
                if time.monotonic() + wait >= deadline:
                    log("Run window would expire during backoff; "
                        "ending run. Next scheduled run continues.")
                    return 0
                time.sleep(wait)
                continue
            if is_capacity_error(exc):
                wait = settings["retry_wait_seconds"]
                log(f"Out of capacity in {ad_name}. "
                    f"Waiting {wait}s before next attempt.")
                if time.monotonic() + wait >= deadline:
                    log("Run window ending; capacity still unavailable. "
                        "Next scheduled run continues. (This is the "
                        "normal outcome most runs.)")
                    return 0
                time.sleep(wait)
                continue
            log(f"ERROR: Oracle rejected the launch "
                f"(status={exc.status}, code={exc.code}): {exc.message}")
            log("Not retrying a non-capacity error. Fix the cause "
                "(see README troubleshooting) and re-run.")
            return 1

        log(f"Launch accepted (instance state: "
            f"{instance.lifecycle_state}). Waiting for RUNNING ...")
        if wait_until_running(compute, instance.id):
            running = compute.get_instance(instance.id).data
            report_success(compute, network, settings, running)
            return 0

        # Died during provisioning: resume retrying if window remains.
        if time.monotonic() >= deadline:
            log("Run window ending after provisioning failure. "
                "Next scheduled run continues.")
            return 0
        log(f"Waiting {settings['retry_wait_seconds']}s, then retrying.")
        time.sleep(settings["retry_wait_seconds"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate env vars and formats only. No Oracle API calls, "
             "no launch attempt.",
    )
    args = parser.parse_args(argv)

    config, settings, problems = validate_env()
    print_plan(settings)

    present = [n for n in REQUIRED_ENV if env(n)]
    log(f"Required env vars present: {present or 'none'} "
        "(values never printed).")

    if problems:
        for problem in problems:
            log(f"ERROR: {problem}")
        return 2

    if args.dry_run:
        log("DRY RUN OK: env vars present and formats look right. "
            "Discovery and launch skipped (no Oracle calls made).")
        return 0

    try:
        return run(config, settings)
    except Exception as exc:  # noqa: BLE001 - top-level clear failure
        log(f"ERROR: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
