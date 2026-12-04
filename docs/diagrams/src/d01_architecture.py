"""D01: components, trust zones and the path of one sign-in through passkey-tpm."""
from spinagram import Diagram

d = Diagram(
    "D01",
    "passkey-tpm architecture",
    subtitle="Your session only relays CTAP and shows prompts; the broker and the TPM decide",
    node_size=(300, 120),
    canvas=(2480, 1000),
    layout={"engine": "flex", "direction": "right", "gap": 36, "route": "ortho"},
    category="architecture",
)
d.stylesheet("passkey-tpm.css")

with d.group(id="flow", class_="bare", direction="right", gap=52):
    with d.group("Your session (untrusted)", id="session", class_="untrusted", direction="down", gap=28, padding=18):
        apps = d.box("Browsers and apps", text="Firefox, Chromium, pam_u2f, ssh", icon="selfhosted:firefox", w=340)
        agent = d.box("passkey-tpm-agent", text="virtual key, presence prompt", icon="selfhosted:rust", w=340)
        tray = d.box("passkey-tpm-tray", text="status, enroll, PIN", icon="network:fingerprint-circle", w=340)

    with d.group("Kernel", id="kernel", class_="kernel", direction="down", padding=18):
        hid = d.box("HID", text="CTAPHID: hidraw ⇄ uhid", icon="selfhosted:arch-linux", w=260)

    with d.group("System (trusted)", id="system", class_="trusted", direction="down", gap=28, padding=18):
        broker = d.box("passkey-tpm-uvd", text="broker, Verus-verified CTAP core", class_="verified",
                       icon="network:padlock-plain")
        with d.group(id="helpers", class_="bare", direction="right", gap=28):
            fprintd = d.box("fprintd", text="fingerprint match", icon="network:fingerprint")
            logind = d.box("logind", text="user at the seat", icon="network:server")
        store = d.box("Per-user state", text="/var/lib/passkey-tpm/<uid>: passkeys, wrapped keys", class_="state",
                      icon="network:server")

    with d.group("TPM 2.0", id="tpm", class_="chip", direction="down", padding=18):
        keys = d.box("Passkey keys", text="usable only through the PIN/UV gates", class_="secret",
                     icon="terrastruct:tech-cpu")

ctap = apps.to(hid, class_="ctap", meaning="CTAP request")
relay = hid.to(agent, "uhid", class_="ctap")
dbus = agent.to(broker, "D-Bus", class_="ctap")
uv = broker.to(fprintd, "verify", class_="verify", meaning="user verification")
broker.to(logind, class_="local")
broker.to(store, class_="local", meaning="local state")
sign = broker.to(keys, "sign", class_="key-use", meaning="key use inside the TPM")
tray.to(broker, "PIN", class_="verify")

d.step("The site asks the virtual security key for a passkey", on=ctap)
d.step("The agent relays the request to the broker, which knows the calling user", on=dbus)
d.step("You touch the reader (or enter the PIN and allow)", on=uv)
d.step("The TPM signs only with the gate the broker just opened", on=sign)

d.callout(store, "Discoverable passkeys get 33-byte IDs; the TPM-wrapped key stays here",
          title="Short IDs", kind="tip", side="bottom")
d.add_legend(items="auto")

diagram = d
