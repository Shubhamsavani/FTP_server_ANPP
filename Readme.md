# Educational Linux Multithreaded FTP Server

A single-file, RFC 959 subset FTP server written in C++17 using sockets. Made as part for Advanced Networking Principles and Protocols subject during my Mtech CSE @NIT Trichy (1st sem).

> **This is not production software.** It exists to help you understand how FTP, sockets, and multithreaded servers actually work — line by line.

---

## Learning Goals

- How FTP's **control vs data channels** differ
- How **PASV (passive) mode** establishes a second TCP connection for transfers
- How a **multithreaded TCP server** works with POSIX sockets
- How **RFC-style text protocols** are parsed and dispatched
- How **directory sandboxing** prevents traversal attacks

---

## Quick Start

### Compile

```bash
g++ ftp_server.cpp -o ftp_server -pthread -std=c++17
```

### Run

```bash
# Serves whichever directory you run it from
./ftp_server
```

Server starts on **port 2121** (no root required).

---

## Connect & Test

### Linux `ftp` client

```bash
ftp -p localhost 2121
# Name: user
# Password: pass
ftp> ls
ftp> get somefile.txt
ftp> put upload.txt
ftp> pwd
ftp> cd subdir
ftp> quit
```

### `lftp` (handles PASV automatically)

```bash
lftp -u user,pass -p 2121 localhost
lftp> ls
lftp> get file.txt
lftp> put upload.txt
lftp> bye
```

### FileZilla

| Field | Value |
|-------|-------|
| Host | `localhost` |
| Port | `2121` |
| Protocol | FTP (plain, no TLS) |
| Logon Type | Normal |
| User | `user` |
| Password | `pass` |
| Transfer Mode | **Passive** (Transfer → Transfer Mode) |

---

## Credentials

Hardcoded for simplicity — no database, no encryption, no PAM.

| Username | Password |
|----------|----------|
| `user` | `pass` |

---

## Supported FTP Commands

| Command | Description |
|---------|-------------|
| `USER` | Accept username |
| `PASS` | Accept password |
| `PWD` | Print working directory |
| `CWD` | Change directory |
| `CDUP` | Go up one directory |
| `LIST` | List files (requires prior `PASV`) |
| `PASV` | Enter passive mode |
| `RETR` | Download a file |
| `STOR` | Upload a file |
| `SIZE` | Get file size |
| `MKD` | Make directory |
| `DELE` | Delete a file |
| `TYPE` | Set transfer type (accepted, binary used) |
| `SYST` | Return system type |
| `NOOP` | Keep-alive |
| `QUIT` | Disconnect |

All other commands return `502 Command not implemented`.

---

## What the Code Teaches

| Function | Concept |
|----------|---------|
| `send_response` / `read_line` | Text-based protocol over raw TCP — how RFC protocols work |
| `parse_command` | Parsing `"VERB arg\r\n"` — protocol tokenization |
| `create_pasv_socket` | **PASV mode** — server opens a second listening socket, encodes `host:port` as `h1,h2,h3,h4,p1,p2`, sends `227` |
| `accept_data_connection` | Client connects to that port; server calls `accept()` → data socket |
| `cmd_list` / `cmd_retr` / `cmd_stor` | Streaming data over the data socket (separate from the control connection) |
| `handle_client` | Full FTP state machine — auth → command loop → `QUIT` |
| `main()` | Classic `socket → bind → listen → accept` loop, each client on its own `std::thread` |
| `safe_path` | Basic directory-traversal sandboxing using `fs::weakly_canonical` |

---

## Architecture Overview

```
main thread
  └── socket() / bind() / listen()
  └── accept() loop
        ├── client A → std::thread(handle_client) [detached]
        ├── client B → std::thread(handle_client) [detached]
        └── ...

Each handle_client thread:
  Control socket (port 2121) ── persistent, text commands
  Data socket    (random port) ── ephemeral, opened per LIST/RETR/STOR via PASV
```

### FTP Response Code Classes (RFC 959)

| Code | Meaning |
|------|---------|
| `1xx` | Positive Preliminary — action started, send more |
| `2xx` | Positive Completion — action done |
| `3xx` | Positive Intermediate — need more info (e.g. password) |
| `4xx` | Transient Negative — try again later |
| `5xx` | Permanent Negative — don't retry |

---

## Limitations (by design)

- **No TLS/SSL** — plain FTP only
- **No active (PORT) mode** — passive (PASV) only
- **No real authentication** — hardcoded credentials
- **IPv4 only** — no IPv6
- **Single root directory** — operations sandboxed to the launch directory
- **No concurrent data transfers per session** — one at a time

---

## Dependencies

- C++17 standard library (`<filesystem>`, `<thread>`, `<string>`, ...)
- POSIX sockets (`<sys/socket.h>`, `<netinet/in.h>`, ...)
- Linux only — tested on Ubuntu

No external libraries. No Boost. No frameworks. No CMake.

---

## File Structure

```
.
├── ftp_server.cpp   # Everything. The whole server.
└── README.md        # This file.
```