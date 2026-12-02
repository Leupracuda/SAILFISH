

### Important: Administrator Authentication

****Administrator Authentication Required****

**SAILFISH requires elevated system privileges to access and operate the necessary system tools.**

**FOR DEVELOPERS RUNNING THE ./BIN ON TERMINAL You will be prompted to enter your administrator password twice: once through the GUI and once through the terminal.**
SAILFISH may request administrator privileges (`sudo`) during startup or when performing operations that require elevated permissions.

Depending on the operation, an authentication prompt may appear in either the graphical interface (GUI) or the terminal (command-line interface).

- **GUI:** Watch for a system authentication dialog appearing on your desktop.
- **Terminal:** Watch the terminal window used to launch SAILFISH for a password prompt.
- Enter your normal Linux user password when requested.
- Some operations may require additional authentication after startup.

These prompts are part of your Linux system's privilege authentication process, not a separate SAILFISH password.

**Important:** If a password prompt appears, SAILFISH may be waiting for authentication before continuing.

 <img width="1272" height="326" alt="2026-12-02_13-38" src="https://github.com/user-attachments/assets/a3c17d85-9355-48fd-8050-dad21c5c375e" />



# SAILFISH — Network, Packet & Systems Toolkit

**SAILFISH** is a Linux-focused network and systems toolkit built to bring several everyday networking, packet-crafting, remote-access, encryption, and Ansible workflows into one desktop application.

Instead of constantly jumping between terminals, remembering command flags, opening separate utilities, and manually stitching everything together, SAILFISH gives you a single workspace where you can inspect networks, investigate services, interact with packets, establish remote connections, transfer files, protect data, and automate operations across multiple machines.

## Who Is It For?

- Pentesters
- Learners
- IT administrators

**Basically anyone who finds command-line workflows cumbersome and just wants to get the job done.**

It is built around a simple idea:

**Making networking easier.**

Whether you're checking which services are exposed on a lab machine, sending a carefully constructed packet, opening an SSH session, transferring a file, encrypting sensitive data, or deploying a playbook across a group of hosts, SAILFISH brings those workflows closer together.

And the interesting part? The panels are connected by a common workflow.

You can discover a service in Net Recon, investigate it, establish a connection through the appropriate workspace, and move on to remote administration or automation.

## Let's Start

---

## 1. Getting Started — The SAILFISH Interface

SAILFISH is organized into four primary workspaces:

| Workspace | Purpose |
|---|---|
| Net Recon | Network discovery, scanning, service inspection, packet operations and communication |
| Remote Uplink | SSH access, remote terminals, SSH hosting and file transfers |
| Cipher Vault | File encryption, decryption and key generation |
| Fleet Ops | Ansible-based infrastructure automation |

Each workspace has its own controls, output areas, and operational workflow.

The goal is to keep the tools organized without making the application feel like four unrelated programs sitting inside one window.

<img width="2488" height="1596" alt="2026-10-28_10-21" src="https://github.com/user-attachments/assets/f3bfb15d-d3d2-46f8-aa7e-054a1c53955c" />

## 2. First Launch, Permissions & System Requirements

Before getting into the individual panels, there are a few things worth understanding.

**NOTE**:**Again..FOR DEVELOPERS RUNNING THE APP ON TERMINAL,a password prompt will appear in your gui AND terminal ...check your terminal for any password prompt and enter your 'sudo' password**

 <img width="1272" height="326" alt="2026-12-02_13-38" src="https://github.com/user-attachments/assets/a3c17d85-9355-48fd-8050-dad21c5c375e" />

SAILFISH is designed to run as your normal Linux desktop user. It does not need to be launched with `sudo`.

Some networking operations require elevated privileges, however. When one of those operations is requested, SAILFISH may ask for your administrator password.

This is intentional.

#### Why does SAILFISH ask for a password?

Certain Linux operations are restricted to privileged users or require specific system capabilities.

Examples include:

- Installing missing native system utilities.
- Performing certain forms of network and operating-system detection.
- Capturing packets from network interfaces.
- Sending raw packets through Scapy.
- Managing firewall rules through nftables.

When administrator access is required, SAILFISH can request authorization through a password dialog and use it for the relevant privileged operation.

The application is not supposed to require you to run the entire graphical interface as root.

**Please do not launch the whole application using `sudo` unless you have a specific reason and understand the desktop-display implications.** Running a graphical application as root can prevent it from accessing your regular user's desktop session.

#### Automatic system-tool installation

On supported Linux distributions, SAILFISH checks for certain native utilities and attempts to install missing ones using the available package manager.

Depending on the distribution, this can include:

- Nmap
- OpenSSH client and server components
- IPRoute2
- nftables
- Ansible
- sshpass
- traceroute

Installation depends on the package manager, internet connectivity, permissions, and repository availability.

Not every Linux distribution exposes the same package names or installation mechanisms. If a tool cannot be installed automatically, SAILFISH may report that it is missing.

#### Important warnings

- SAILFISH requires a working graphical desktop display.
- Packet capture may require additional permissions or capabilities.
- Firewall operations can change real system networking behavior.
- Remote SSH operations require a reachable host and an SSH service.
- Ansible operations require a valid inventory and playbook.
- Only investigate networks and machines you own or have permission to administer.

---

## 3. NET RECON — Network Reconnaissance

Net Recon is the network investigation workspace.

It provides a graphical interface for scanning hosts, inspecting open ports, identifying services, examining network information, and carrying out selected packet and communication operations.

The scanning engine uses Nmap, with Python integration through `python-nmap`.

Think of it as your starting point when you want to understand what is happening on a network.

You have a target. You choose how deeply you want to investigate it. SAILFISH performs the scan and presents the results in its output area.

From there, you can move into service investigation and connection workflows.

### 3.1 Target Selection — Where Do We Begin?

**For this tutorial, we'll use a router at `192.168.1.1`.**

<img width="2482" height="1586" alt="2026-10-28_10-23" src="https://github.com/user-attachments/assets/c3f08987-6d08-48a5-826c-d900ec524bf2" />

### But Wait... We Have Scan Profiles

<img width="820" height="338" alt="2026-11-28_21-44" src="https://github.com/user-attachments/assets/1dadddf8-f8c6-401d-a0d2-522339e629f7" />

### 3.2 Scan Profiles — From Quick Checks to Deeper Inspection

SAILFISH provides several scan profiles, each intended for a different level of investigation.

#### Fast Scan

A quick starting point when you want an initial overview without immediately performing a broad scan.

Useful for checking a small selection of ports and getting a quick indication of what might be exposed.

#### Common Services

Focuses on frequently used service ports.

This is a practical starting point when you are looking for familiar services such as SSH, HTTP, HTTPS, and other commonly exposed network services.

#### Deep Scan

Designed for broader port coverage and optional deeper detection.

Use it when an initial scan is not enough and you want more information about the target.

#### All TCP + UDP

Broadens the investigation to include TCP and UDP port coverage.

This can take considerably longer than a smaller scan, depending on the target and network conditions.

#### Comprehensive Network

A broader scan profile that enables additional service, operating-system, and script-related detection options.

It is intended for more extensive investigation.

#### Host Discovery

Sometimes you don't need a full port scan immediately.

Host Discovery focuses on finding responding hosts, helping you establish which machines appear reachable before moving into more detailed inspection.

#### Custom

For users who want more direct control.

You can adjust the scan settings and provide your own port and discovery configuration rather than relying entirely on predefined profiles.

### 3.3 Port Selection, Timing & Detection

Scanning is not just about entering an IP and pressing a button.

The ports you investigate, the timing you select, and the detection options you enable all affect the results.

SAILFISH supports port expressions such as:

```text
22,80,443
21-1024
1-65535
```

**The port syntax is similar to Nmap and Zenmap because SAILFISH uses Nmap underneath.**

You can use these to focus an investigation on specific services or broaden the port range.

#### Timing templates

<img width="668" height="244" alt="2026-11-28_21-47" src="https://github.com/user-attachments/assets/547f8d66-c0d3-4842-a5f8-c7ed98b27838" />

The timing settings influence how aggressively Nmap performs its operations.

- **T1:** Slower scanning behavior.
- **T3:** Balanced timing.
- **T4/T5:** More aggressive timing, potentially noisier on the network.

A faster scan is not automatically a better scan.

**Firewalls, network congestion, packet loss, rate limiting, and target configuration can all affect what you see.**

#### Service and version detection

Service detection helps identify what may be listening behind an open port.

For example, instead of simply seeing that port 22 is open, you may receive information indicating that an SSH service is running.

#### Operating-system detection

SAILFISH can request operating-system detection through Nmap.

This can help build a better picture of the target, although OS fingerprinting is not guaranteed to identify every machine accurately.

#### NSE scripts

The comprehensive scan options can include Nmap Scripting Engine functionality.

NSE can provide additional information about supported services and network behavior.

Be aware that deeper detection can take longer and may require additional privileges. Some targets and firewalls will also restrict the information available.

### 3.4 Start Mapping — Scan, Observe, Investigate

**Let's continue:**

<img width="2482" height="1586" alt="2026-10-28_10-23" src="https://github.com/user-attachments/assets/a1f6fbe5-8454-4e49-be0f-cd3660ae865b" />

Once the target and scan profile are configured, press **Start Mapping**.

SAILFISH begins the scan and displays the resulting information in its output area.

Depending on the scan, the output can include:

- Discovered hosts.
- Open, closed, or filtered ports.
- Detected services.
- Service and version information.
- Operating-system detection results, when available.
- Additional scan and script output.

The output area is important because it gives you the actual results rather than simply displaying a success message.

You can inspect the information and decide what to investigate next.

#### Stopping an operation

If you need to stop a scan, use **Stop Mapping**.

This requests cancellation of the running operation. Depending on the Nmap operation currently in progress, cancellation may not be instantaneous.

### 3.5 Network Information — Know Your Own Address

Net Recon also provides local and public IP information.

The private IP section displays the local network address detected by SAILFISH.

The public IP section performs an online lookup.

You can copy either address and use the private IP as the Net Recon target when appropriate.

A small but important distinction: your public IP may represent a NAT gateway or VPN endpoint rather than the address assigned directly to your computer.

### 3.6 Traceroute — Follow the Network Path

<img width="1510" height="310" alt="2026-11-28_21-59" src="https://github.com/user-attachments/assets/333bf13a-0722-45f6-b3d2-fa737ec930bd" />

A successful connection does not always tell you how traffic reaches its destination.

Traceroute provides a different perspective.

Enter a destination hostname or IP address and press **Run Traceroute**.

SAILFISH attempts to trace the network path using available system utilities.

Depending on what is installed, it can use tools such as:

- `traceroute`
- `tracepath`
- BusyBox `traceroute`
- Nmap

The output displays the available hop information and command results.

This is useful when investigating routing problems, unexpected network paths, or connectivity issues between systems.

Keep in mind that some routers intentionally do not respond to traceroute probes, so missing hops do not necessarily mean that traffic has stopped.

### 3.7 Protocol Console — From Discovery to Connection

Finding an open port is only the beginning.

The Protocol Console provides additional connection-oriented operations.

This is where you can move from identifying a service to testing whether a connection can actually be established.

The workflow is straightforward:

1. Investigate the target through Net Recon.
2. Identify a service and its relevant port.
3. Select the appropriate protocol operation.
4. Provide the required connection details.
5. Attempt the connection.
6. Inspect the returned output.

**The console supports connection operations for selected protocols, including TCP, UDP, and SSH. This lets you investigate a service and then test a connection to it.**

For this example, we'll use our device and its HTTPS service:

<img width="2456" height="1578" alt="2026-10-28_10-33" src="https://github.com/user-attachments/assets/925e4ca8-1759-4de1-9f0f-a02ecd4f85ea" />

The result helps distinguish between a port that merely appears open and a service that actually responds to the connection attempt.

**We'll test port `443`:**

<img width="2478" height="1580" alt="2026-10-28_10-34" src="https://github.com/user-attachments/assets/5713b9de-5364-43f9-bfe1-1aca4b4da556" />

And there it is:

<img width="2492" height="1576" alt="2026-10-28_10-35" src="https://github.com/user-attachments/assets/24aa78e4-f62d-4063-afa2-10819c54eab7" />

Open the target's HTTPS web service in your browser to access its web interface.

<img width="2316" height="700" alt="2026-10-28_10-36" src="https://github.com/user-attachments/assets/057926f7-c668-4731-b281-f10796f51fe7" />

### 3.8 QUICK PULSE — Single-Packet Crafting

Now for one of the features that makes Net Recon a little more interesting.

Sometimes you do not want to launch an entire scan.

Sometimes you want to construct one packet, send it, and observe what happens.

That's where **Quick Pulse** comes in.

It is a single-packet testing area designed to make selected packet operations accessible through a graphical interface.

**Instead of writing a complete Scapy script for every small experiment**, you can select a packet type, configure its parameters, and send it directly.

#### Supported packet types

**ARP**

Used for local-network address resolution experiments.

You can send an ARP request and inspect available replies.

**ICMP (Ping)**

Send an ICMP packet to a destination and inspect responses.

Useful for basic reachability testing and packet-level experiments.

**TCP SYN**

Construct and send a TCP SYN packet to a selected destination port.

The returned response can provide information about the target's TCP behavior.

**UDP**

Send a UDP packet to a destination port, optionally with a payload.

This is useful for controlled UDP testing.

**Raw Ethernet**

Construct and send a raw Ethernet frame through a selected interface.

This operation works at a lower level than ordinary application communication and may require elevated privileges.

**DNS Query**

Send a DNS query for a specified name and inspect any returned answer.

#### Packet configuration

Depending on the selected packet type, the controls allow you to configure values such as:

- Destination IP.
- Source IP, where applicable.
- Destination port.
- Source port.
- Network interface.
- Ethernet destination.
- Payload.
- Packet count.

The packet operation is performed through Scapy.

#### The one-click workflow

Select the packet type, fill in the relevant fields, and press the send button.

SAILFISH performs the packet operation and presents available responses in the output area.

This is particularly useful for small, controlled experiments where you want to work directly with packet construction without having to build a separate script every time.

**DO NOT INJECT OR POISON TRAFFIC ON NETWORKS WITHOUT AUTHORIZATION**

<img width="2354" height="564" alt="2026-11-28_22-21" src="https://github.com/user-attachments/assets/40a2dab5-19ae-4817-97e2-768801696a46" />

**Here we'll try ICMP:**

<img width="2426" height="618" alt="2026-10-28_10-39" src="https://github.com/user-attachments/assets/8e47e130-f509-49b2-9215-8244cda91788" />

**Here we'll try ARP, targeting the local network:**

<img width="2426" height="582" alt="2026-10-28_10-40" src="https://github.com/user-attachments/assets/3bfe9c8e-83b3-48b3-b3cc-7b7d5576df00" />

**And there it is — the reply.**

#### An important note about privileges

Raw packet operations may require administrator authorization.

SAILFISH can request the necessary elevation for supported packet operations rather than requiring the entire application to run as root.

Only send packets to systems and networks where you have authorization to perform testing.

---

## 4. REMOTE UPLINK — SSH, Remote Terminals & File Transfers

Remote Uplink is where SAILFISH moves beyond network discovery and into remote system access.

You have identified a machine. You know its address. You have the necessary credentials.

Now you want to connect to it.

Remote Uplink provides an SSH-oriented workspace for establishing remote sessions, interacting with connected machines, accepting inbound SSH connections through host mode, and transferring files.

It is designed to keep remote access and file operations together.

<img width="2446" height="1548" alt="2026-11-28_22-28" src="https://github.com/user-attachments/assets/7a8df407-19fe-4308-859a-e39bcbe832ab" />

### 4.1 SSH Device Profiles — Multiple Remote Connections

Remote administration often involves more than one machine.

You might have a development workstation, a Linux server, a virtual machine, a network appliance, or several lab systems.

**Remote Uplink supports multiple SSH device profiles so you can configure and manage separate remote destinations within the same workspace.**

A device profile contains the connection information needed to reach a host.

Typical fields include:

- Hostname or IP address.
- SSH port.
- Username.
- Password, where used.
- Private-key path, where used.

The usual SSH port is 22, although custom ports are supported.

#### Connecting to a device

Enter the host details in the relevant device profile and press **Connect**.

SAILFISH attempts to establish the SSH session and reports the connection status.

Once connected, you can use the selected device's terminal interface.

You can work with multiple configured device profiles without having to repeatedly rebuild the connection details from scratch.

The actual number of simultaneous sessions depends on the configured profiles, available system resources, and remote SSH servers.

**Here we'll test a connection to a Docker container at `172.17.0.2`:**

<img width="2460" height="1550" alt="2026-10-31_19-37_1" src="https://github.com/user-attachments/assets/70088b74-4824-48cd-adc3-770f0755d9e1" />

### 4.2 Remote Terminal — Work on the Connected Machine

After a successful connection, the remote terminal becomes your working interface.

Commands entered through the terminal are executed on the selected remote host rather than on your local computer.

This is an important distinction.

Your local machine is the SSH client. The remote machine executes the command.

The terminal includes a send operation and a keyboard shortcut for interrupting a running command.

#### Sending commands

Enter a command and press Enter or use the Send button.

The resulting output is displayed in the remote terminal area.

#### Interrupting a command

Use **Ctrl+C / Interrupt** when you need to interrupt a running operation.

#### Disconnecting

When you are finished, disconnect from the selected device.

It is good practice to close sessions you no longer need, especially when working with multiple hosts.

### 4.3 SSH Host Mode — Your Machine Becomes the Host

Here is another interesting part of Remote Uplink.

SAILFISH is not limited to connecting outward.

It can also start an SSH server on your local machine through its SSH Host mode.

In other words, your computer can become the machine accepting an incoming SSH connection.

This is useful when you want another authorized machine to connect into your system.

#### How Host Mode works

When you start Host Mode, SAILFISH launches an SSH server process using a temporary SSH configuration.

It displays information such as:

- Listening address.
- Listening port.
- Local username.
- Authorized-keys location.
- Connection status.

The server uses public-key authentication.

The connecting client's public key must be installed in the relevant `authorized_keys` file.

The host key used by the SSH server is separate from your account password.

#### Connecting to your SAILFISH host

Once Host Mode is running:

1. Check the listening address and port.
2. Make sure the remote machine can reach your computer.
3. Install the connecting client's public key in the authorized-keys file.
4. Connect from the remote machine using its SSH client.

The address displayed as the local bind address tells you where the server is listening. The remote client must use an address reachable from its own network.

**You can create multiple host-device interfaces for incoming connections. The number is not fixed, but creating many interfaces may cause loading delays or minor glitches. Use `Update Layout` to create the required number of interfaces.**

<img width="2452" height="1550" alt="2026-10-31_19-43" src="https://github.com/user-attachments/assets/76cf0793-ea86-4ddf-b012-79b7fd10735a" />

#### Stopping Host Mode

Use the stop-host operation when you no longer want to accept inbound SSH connections.

SAILFISH terminates the SSH host process and cleans up its temporary configuration.

<img width="2488" height="1562" alt="2026-10-31_19-38" src="https://github.com/user-attachments/assets/1b601794-4794-4da7-bc16-43a4c9cdee86" />

### 4.4 SFTP / SCP — Secure File Transfer

Remote access is useful, but sometimes you simply need to move a file.

Remote Uplink includes two transfer methods:

- **SFTP**
- **SCP**

Both operate through SSH-based remote access, but their transfer workflows are different.

#### SFTP — Secure File Transfer Protocol

SFTP provides file operations over an SSH connection.

You can select a remote host, configure authentication, choose a local file, and specify the remote destination.

For downloads, you provide the remote file path and the local destination.

SAILFISH supports file upload and download operations through the SFTP client.

#### SCP — Secure Copy

SCP provides another way to transfer files between local and remote machines.

It is useful when you want a direct copy operation through the OpenSSH client.

You can configure the remote host and authentication details, then specify the source and destination paths.

#### Uploading a file

The upload workflow moves a local file to the remote machine.

1. Select the connection profile or provide the connection details.
2. Choose SFTP or SCP.
3. Select the local file.
4. Enter the remote destination.
5. Start the upload.
6. Inspect the output for completion or an error.

#### Downloading a file

The download workflow moves a remote file onto your local machine.

1. Select the remote host.
2. Choose the transfer protocol.
3. Enter the remote file path.
4. Select the local destination.
5. Start the download.
6. Check the output and verify the resulting file.

The remote account must have permission to read the source file or write to the destination directory.

For downloads, make sure the remote path points to a file rather than a directory when using the single-file transfer workflow.

#### Authentication

You can use the SSH credentials associated with a primary device profile or provide connection details directly.

SSH key authentication is recommended where practical.

Password-based SCP operations may require `sshpass` on the local machine.

#### A practical warning

A successful SSH connection does not automatically mean every file-transfer operation will succeed.

The remote account may lack permissions, the destination directory may not exist, or the remote path may be incorrect.

Always inspect the transfer output and verify that the resulting file is present.

---

## 5. CIPHER VAULT — File Encryption & Key Management

Network access and remote file transfers are useful, but moving a file securely is only one part of protecting information.

Cipher Vault provides a dedicated place for encrypting and decrypting files.

It supports symmetric encryption using a shared password or key file, as well as asymmetric RSA keypair encryption through a hybrid workflow.

The idea is simple: choose a file, select an encryption method, provide the appropriate secret or key, and generate an encrypted output.

<img width="2464" height="1566" alt="2026-11-28_22-47" src="https://github.com/user-attachments/assets/7816d165-6df5-4aae-bcef-24497a1e0e33" />

### Current Encryption Options

<img width="2422" height="882" alt="2026-11-28_22-50" src="https://github.com/user-attachments/assets/b6f57a5d-9f48-414d-842d-5ccf47a008d7" />

### 5.1 Symmetric Encryption — Shared Password

This mode uses a shared password.

Both the sender and recipient must know the same password to encrypt and decrypt the file.

When encrypting, SAILFISH generates a random salt and derives an encryption key from the supplied password.

The resulting encrypted file is written using the application's encrypted-file format.

#### Workflow

1. Select the input file.
2. Choose **Symmetric — Password (Shared Key)**.
3. Enter a password.
4. Choose the output path or allow SAILFISH to generate the default one.
5. Select Encrypt.

The default encrypted filename uses the `.libromenc` extension.

To decrypt, select the encrypted file, choose the same mode, provide the original password, and select Decrypt.

**Important:** If you lose the password, you may not be able to recover the original data.

### 5.2 Symmetric Encryption — Shared Key File

Instead of entering a password, you can use a shared key file.

Cipher Vault includes a key-generation operation that creates a Fernet-compatible shared key.

The generated key is saved to a location you choose.

Anyone who possesses that key can decrypt files encrypted with it.

Treat it like a password, because that is effectively what it is: a secret that must be protected.

#### Workflow

1. Generate a shared key file, or select an existing compatible key.
2. Choose the file you want to encrypt.
3. Select **Symmetric — Key File (Shared)**.
4. Select the key file.
5. Encrypt the file.

For decryption, use the same key file.

Do not lose the key, and do not send it through the same unprotected channel as the encrypted file.

### 5.3 Asymmetric Encryption — RSA Keypair (Hybrid)

This is the more interesting option when you want to send encrypted files to another person without sharing one common secret password.

Cipher Vault can generate a 3072-bit RSA keypair.

The keypair contains two separate files:

- A private key.
- A public key.

The public key can be shared with people who need to encrypt files for you.

The private key must remain under your control.

#### How the workflow works

Imagine you want someone to send you a protected file.

You generate an RSA keypair and provide that person with your public key.

They use the public key to encrypt the file.

You then use your private key to decrypt it.

The hybrid design combines RSA-based key protection with symmetric file encryption, allowing the application to handle file encryption without using RSA directly as a bulk-file cipher.

#### Key protection

Your private key is extremely important.

Do not publish it, casually share it, or leave it in a public repository.

The public key is intended to be distributed. The private key is not.

### 5.4 Encrypting and Decrypting Files

Cipher Vault provides input and output file selection.

You can choose the source file and specify where the resulting encrypted or decrypted file should be saved.

If an output path is not supplied, SAILFISH can generate a default filename.

For encryption, the default extension is `.libromenc`.

For decryption, SAILFISH attempts to restore the original filename when the encrypted file uses that extension. Otherwise, it uses a `.dec` suffix.

#### Important security notes

- Keep passwords and private keys private.
- Back up keys securely.
- Do not assume an encrypted file can be recovered without its required secret.
- Verify that the decrypted output is the file you expected.
- Do not treat encryption as a replacement for secure backups.

Cipher Vault is intended to make file protection more accessible without removing the responsibility of handling secrets properly.

---

## 🤖 6. FLEET OPS — Ansible Automation

Welcome to Fleet Ops.

This is where SAILFISH moves from working with individual machines to managing groups of machines.

Fleet Ops provides a graphical interface for running Ansible operations from your local computer.

Ansible is a powerful automation tool used to configure systems, deploy software, manage services, and perform repeatable administrative tasks.

SAILFISH brings selected Ansible workflows into its own workspace.

Instead of manually typing every command, you can select an inventory, choose a playbook, configure a target limit, and execute the operation.

<img width="2490" height="1558" alt="2026-11-28_22-53" src="https://github.com/user-attachments/assets/dc0be364-9fc2-421b-b06a-2897aac92769" />

### 6.1 The Control Node

The computer running SAILFISH acts as the Ansible control node.

Ansible is executed locally on that machine.

The managed machines are the remote hosts defined in your inventory.

For most Ansible modules, managed Linux machines need SSH access and Python available.

Ansible itself does not normally need to be installed on every managed host.

This distinction matters:

**The control node runs the automation. The managed nodes receive and execute the tasks.**

### 6.2 Inventory — Define Your Machines

An Ansible inventory tells Ansible which machines it can manage.

It can contain individual hosts, groups, and host-specific variables.

For example:

```ini
[lab]
192.168.1.8
192.168.1.9

[lab:vars]
ansible_user=ubuntu
```

This defines a group called `lab` containing two machines.

The group variable specifies the SSH username.

In Fleet Ops, select your inventory file using the inventory selection field.

You can then use the inventory as the target source for your playbook operations.

Here we'll use a small example:

<img width="2496" height="1566" alt="2026-10-31_20-45" src="https://github.com/user-attachments/assets/8d7bbbf6-841c-44c1-bc6a-001235dc1c90" />

### 6.3 Playbooks — Describe What You Want Done

An Ansible playbook is a YAML file describing the tasks to perform.

Instead of issuing every command manually, you define the desired operations in a structured file.

For example, a playbook might:

- Install a package.
- Create a directory.
- Copy a configuration file.
- Configure a firewall.
- Manage a service.
- Prepare a machine for deployment.

Select your playbook file through the Fleet Ops interface.

The playbook and inventory work together: the inventory identifies the machines, while the playbook describes the work.

<img width="2042" height="1128" alt="2026-12-02_13-47" src="https://github.com/user-attachments/assets/ecdf8481-6e58-4b03-96d8-28c2487d17d7" />


### 6.4 Limit Host / Group — Control the Scope

Sometimes you do not want to run an operation against every machine in your inventory.

Fleet Ops provides a host/group limit field.

You can use it to restrict an operation to a particular host or group.

For example:

```text
192.168.1.8
```

Or

```text
lab
```

Leaving the limit empty allows the playbook to target the hosts defined by its inventory and playbook configuration.

Always double-check the selected scope before running an operation.

### 6.5 Check / Dry Run

Fleet Ops includes a **Check / Dry Run (`--check`)** option.

This asks Ansible to perform a check-mode run where supported by the playbook and its modules.

It is useful when you want to inspect the proposed changes before applying them.

However, check mode is not a universal guarantee that a playbook is error-free.

Some modules do not fully support check mode, and certain runtime problems may only appear during an actual execution.

Treat it as a useful safety step, not a substitute for reviewing your playbook.

<img width="2488" height="1574" alt="2026-10-31_20-47" src="https://github.com/user-attachments/assets/6d1610fc-3246-4e3d-9fb4-98c2638d1234" />

### 6.6 Ping Hosts — Test Reachability

Before running a large operation, you may want to check whether the managed machines are reachable through Ansible.

Use **Ping Hosts**.

This performs an Ansible connectivity check against the selected inventory and target scope.

It helps identify basic connection and authentication problems before attempting more complex automation.

A successful ping is a useful indication that Ansible can communicate with the host.

It does not guarantee that every administrative task will succeed.

<img width="2494" height="1572" alt="2026-10-31_20-51" src="https://github.com/user-attachments/assets/d4ea44de-ff01-46d2-9d25-2effb16acac7" />

### 6.7 Run Playbook — Execute the Automation

Once the inventory, playbook, and target scope are configured, you can run the selected playbook.

Press **Run Playbook** to start execution.

SAILFISH displays the resulting output in the Fleet Ops output area.

Depending on the playbook, this can include:

- Task execution results.
- Changed or unchanged task information.
- Host-specific output.
- Connection failures.
- Permission errors.
- Module errors.
- Unreachable host reports.

Use the output to understand what Ansible actually did.

<img width="2476" height="1570" alt="2026-10-31_20-52" src="https://github.com/user-attachments/assets/83291be5-c886-4fc3-b8c8-6442bfe4b43a" />

#### Stop

If an operation needs to be stopped, use the Stop control.

This requests termination of the running Ansible operation.

### 6.8 Parse / Map Inventory — Understand Your Fleet

Fleet Ops also provides an inventory parsing and mapping operation.

It reads the selected inventory and summarizes the groups and hosts it finds.

You can also supply a host or group selector to filter the address mapping.

The resulting output can show:

- Inventory groups.
- Number of hosts in each group.
- Inventory host identifiers.
- Resolved host addresses.
- SSH ports.
- User information, where available.

This is useful when working with larger inventories and when you want to understand how your hosts are organized before launching an operation.

### 6.9 SSH Authentication & Troubleshooting

Fleet Ops uses SSH to communicate with managed Linux hosts.

SSH key authentication is recommended.

Password authentication may require `sshpass` on the local control node.

SAILFISH can use its configured SSH credentials as defaults for hosts that do not have their own credentials defined in the inventory. Per-host inventory settings take precedence.

A few common problems:

**UNREACHABLE**

Check the host address, SSH port, routing, firewall and SSH service.

**Permission denied**

Check the username, authentication method, authorized keys and remote SSH policy.

**Missing sshpass**

Use SSH key authentication or install `sshpass` on the control node if password-based automation is required.

**Service management errors**

A task that attempts to manage a service through systemd may fail on a container or environment that does not run systemd as PID 1. This is an environment limitation, not necessarily a failure of Ansible itself.

---

## 7. A Typical SAILFISH Workflow

The four workspaces are useful individually, but they also make sense as part of one larger workflow.

Here is an example of how someone might use SAILFISH during an authorized lab investigation.

#### Step 1 — Discover

Open Net Recon.

Enter a target IP or CIDR range and run an appropriate scan.

Review the available hosts, ports and detected services.

#### Step 2 — Investigate

Look more closely at the services you discovered.

Use the Protocol Console or other appropriate testing options to examine connectivity.

Use Quick Pulse for controlled packet experiments when needed.

#### Step 3 — Connect

Open Remote Uplink.

Configure an SSH device profile and connect to the machine.

Use the remote terminal to inspect or administer the host.

#### Step 4 — Transfer

If you need to move a file, use SFTP or SCP.

Upload configuration files, retrieve logs, or move other authorized data between systems.

#### Step 5 — encrypt 

Open Cipher Vault.

Encrypt a file before sharing it or decrypt a file received from another party.

Choose the appropriate password, shared-key or RSA keypair workflow.

#### Step 6 — Ansible

Open Fleet Ops.

Select an inventory and playbook.

Check the target scope, perform a connectivity test, and execute the automation.

The result is a workflow that moves from discovery to access, file handling, data protection and infrastructure management.

Not every task needs every panel, of course. Use the workspace that makes sense for the job.

---

## 8. Important Operational Warnings

SAILFISH interacts with real network interfaces, remote systems, files, and operating-system utilities. It relies on established tools to perform many of these operations.

**SAILFISH was developed on Parrot OS with the goal of making common networking and systems workflows easier to access.**

A few things deserve special attention.

#### Administrator permissions

Some operations require elevated privileges.

SAILFISH may request your Linux administrator password when necessary.

Do not run the entire application as root simply to avoid individual permission prompts.

#### Network scanning and connection

Only scan networks and systems you own or are explicitly authorized to test.

Aggressive scans can generate significant traffic and may trigger monitoring systems or security controls.

#### Packet crafting

Raw packet operations can affect real networks.

Verify the destination, interface, protocol and packet parameters before sending.


#### SSH Host Mode

When you enable SSH Host Mode, your machine begins accepting inbound SSH connections on the configured listening address and port.

Use appropriate network restrictions and trusted public keys.

Stop Host Mode when it is no longer required.

#### File transfers

Check both the local and remote file paths.

Make sure the remote account has the necessary permissions.

Always verify the downloaded or uploaded file.

#### Encryption

Do not lose your passwords, shared keys or private RSA keys.

Keep backups in a secure location.

#### Linux compatibility

SAILFISH is designed as a Linux desktop application.

Its runtime behavior can vary between distributions because of differences in package managers, system libraries, desktop environments, privileges and native utilities.

The Ubuntu 22.04 x86-64 build is a baseline, not a guarantee of compatibility with every Linux distribution or CPU architecture.

---

## 9. Technologies & Components

SAILFISH brings together several established technologies.

| Technology | Role |
|---|---|
| Python | Application logic |
| CustomTkinter | Desktop interface |
| Nmap | Network scanning |
| python-nmap | Python integration with Nmap |
| Scapy | Packet construction and transmission |
| Paramiko | SSH and SFTP operations |
| OpenSSH | SSH, SCP, SFTP and SSH server utilities |
| Ansible | Infrastructure automation |
| Cryptography | File encryption and key operations |
| PyShark | Packet analysis integration |
| Pillow | Image handling |

Some components are Python libraries bundled with the application. Others are native Linux utilities that may need to be installed separately.

Refer to the included tools and dependencies documentation for the distinction.

---

## 10. A Note From the Developer

**Ubuntu 22.04 LTS (64-bit, x86_64) is the primary target for SAILFISH. This is the environment used for the Docker build.**

SAILFISH started with a simple goal: **making common tasks easier without having to remember command-line syntax for every operation.**

**The application may take a little time to initialize, particularly while the graphical interface loads. You may also notice occasional minor glitches or interface delays. These are known areas for improvement as the project develops.**

SAILFISH is a growing systems-oriented project. **Its purpose is not to replace the underlying tools it uses**, but to make selected workflows easier to access, understand and operate through one interface.



Thanks for taking the time to explore it.

---

## 11. License & Ownership

SAILFISH is provided for community use under the terms of the included `LICENSE` file. Please read the license before copying, modifying, or redistributing the project.
