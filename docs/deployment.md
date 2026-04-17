# Deployment

Networkchart needs raw-socket access to capture packets. How you get that
depends on your host OS.

## 1. Linux host (native)

Simplest path. BPF / AF_PACKET is built into the kernel; you just need
`CAP_NET_RAW`.

```bash
python3 -m venv .venv
.venv/bin/pip install -e .
sudo .venv/bin/python -m networkchart -i eth0
```

Then open <http://127.0.0.1:8088/>.

If you'd rather avoid `sudo`, grant the venv's python the capability once:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip .venv/bin/python
.venv/bin/python -m networkchart -i eth0      # no sudo needed
```

## 2. macOS host (native)

macOS exposes BPF devices (`/dev/bpfN`). Add yourself to the `access_bpf`
group so you don't need `sudo`:

```bash
sudo dseditgroup -o edit -a "$(whoami)" -t user access_bpf
# log out + back in
.venv/bin/python -m networkchart -i en0
```

Monitor mode is not supported on stock macOS drivers.

## 3. Docker (Linux host, or VM on macOS/Windows)

```bash
# From the repo root:
IFACE=eth0 docker compose up --build
```

The container uses `network_mode: host` and `NET_ADMIN` / `NET_RAW` so
Scapy can see the physical interface. That also means the container is
**not** network-isolated — only run it on hosts you trust.

On Docker Desktop (macOS / Windows) the container only sees Docker's
internal VM network, not your Wi-Fi. To capture your actual LAN traffic
from a Mac or Windows host, run the container inside a Linux VM that has
its own NIC (see below).

## 4. Linux VM from macOS/Windows host

Recommended for Mac/Windows users who want a real capture.

1. Provision a Linux VM with bridged networking (Multipass, UTM, Parallels,
   Hyper-V, or VMware — **not** host-only / NAT).
2. SSH into it, clone the repo, and use one of:
   - `docker compose up` (option 3), or
   - native install (option 1).
3. Optionally use `scripts/deploy_kali.sh` and `scripts/start_kali.sh` to
   rsync the code and manage the remote capture from your host terminal:

```bash
export KALI_HOST=192.168.1.100     # your VM's bridged IP
export KALI_USER=kali              # or whatever user you set up
export KALI_KEY=~/.ssh/id_kali     # your SSH key

./scripts/deploy_kali.sh
./scripts/start_kali.sh -i eth0
```

For Wi-Fi monitor mode the VM must have a USB Wi-Fi adapter passed through
— virtual NICs cannot enter monitor mode.

## 5. Active MITM with bettercap (advanced, **lab only**)

`scripts/start_bettercap.sh` orchestrates bettercap on the remote capture
host to ARP-spoof + sniff the segment. **Read the legal warning at the top
of the script before running it.** Only use on networks you own or have
written permission to test.

```bash
export KALI_HOST=192.168.1.100
./scripts/start_bettercap.sh --ssid "MyHomeWiFi" --no-spoof   # passive first
./scripts/start_bettercap.sh --targets 192.168.1.50            # scoped spoof
```

Prefer `--no-spoof` whenever possible — it still surfaces every DNS query
without touching ARP.
