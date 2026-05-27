// =============================================================================
// ftp_server.cpp - Educational Linux Multithreaded FTP Server (RFC 959 Basics)
// =============================================================================
// Compile: g++ ftp_server.cpp -o ftp_server -pthread -std=c++17
// Run:     ./ftp_server
// =============================================================================
// LEARNING GOALS:
//   - How FTP control vs data channels work
//   - How PASV (passive) mode establishes a data connection
//   - How multithreaded TCP servers work with POSIX sockets
//   - How RFC-style text protocols are parsed
// =============================================================================

#include <iostream>
#include <string>
#include <sstream>
#include <vector>
#include <thread>
#include <filesystem>
#include <fstream>
#include <algorithm>
#include <cstring>
#include <cerrno>

// POSIX / Linux networking headers
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <pwd.h>
#include <grp.h>
#include <ctime>

namespace fs = std::filesystem;

// =============================================================================
// CONFIGURATION
// =============================================================================

constexpr int    FTP_PORT        = 2121;      // Non-privileged port (no sudo needed)
constexpr int    BACKLOG         = 10;        // Max pending connections
constexpr int    BUFFER_SIZE     = 4096;      // Read/write buffer
constexpr char   FTP_USER[]      = "user";    // Hardcoded credentials
constexpr char   FTP_PASS[]      = "pass";
const     fs::path ROOT_DIR      = fs::current_path(); // Restrict to CWD at startup

// =============================================================================
// UTILITY: Send a formatted FTP response line over a socket
// FTP responses look like: "220 Welcome to FTP\r\n"
// =============================================================================
void send_response(int sock, const std::string& msg) {
    std::string line = msg + "\r\n";
    send(sock, line.c_str(), line.size(), 0);
}

// =============================================================================
// UTILITY: Read one CRLF-terminated line from a socket
// FTP commands are terminated with \r\n per RFC 959
// =============================================================================
std::string read_line(int sock) {
    std::string line;
    char ch;
    while (true) {
        int n = recv(sock, &ch, 1, 0);
        if (n <= 0) break;          // Connection closed or error
        if (ch == '\n') break;      // End of line
        if (ch != '\r') line += ch; // Strip carriage return
    }
    return line;
}

// =============================================================================
// UTILITY: Parse "COMMAND arg" from a raw FTP line
// Returns {UPPERCASE_COMMAND, argument}
// =============================================================================
std::pair<std::string, std::string> parse_command(const std::string& line) {
    std::istringstream ss(line);
    std::string cmd, arg;
    ss >> cmd;
    std::getline(ss, arg);
    // Trim leading space from argument
    if (!arg.empty() && arg[0] == ' ') arg = arg.substr(1);
    // Normalize command to uppercase
    std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper);
    return {cmd, arg};
}

// =============================================================================
// UTILITY: Ensure a path stays inside the ROOT_DIR (basic sandbox)
// Prevents directory traversal attacks (e.g., "CWD ../../etc")
// =============================================================================
fs::path safe_path(const fs::path& cwd, const std::string& input) {
    fs::path target;
    if (!input.empty() && input[0] == '/')
        target = ROOT_DIR / input.substr(1); // Absolute FTP path → relative on disk
    else
        target = cwd / input;
    // Canonicalize resolves ".." etc.
    std::error_code ec;
    auto canonical = fs::weakly_canonical(target, ec);
    // Ensure result is still inside ROOT_DIR
    auto root_str = ROOT_DIR.string();
    auto canon_str = canonical.string();
    if (canon_str.substr(0, root_str.size()) != root_str)
        return ROOT_DIR; // Reject traversal, fall back to root
    return canonical;
}

// =============================================================================
// UTILITY: Format a directory listing entry (like `ls -l`)
// Produces: "-rw-r--r-- 1 user group 1234 Jan 01 00:00 file.txt"
// =============================================================================
std::string format_list_entry(const fs::directory_entry& entry) {
    struct stat st;
    if (stat(entry.path().c_str(), &st) != 0) return "";

    // File type and permissions
    char perms[11];
    perms[0] = S_ISDIR(st.st_mode) ? 'd' : '-';
    perms[1] = (st.st_mode & S_IRUSR) ? 'r' : '-';
    perms[2] = (st.st_mode & S_IWUSR) ? 'w' : '-';
    perms[3] = (st.st_mode & S_IXUSR) ? 'x' : '-';
    perms[4] = (st.st_mode & S_IRGRP) ? 'r' : '-';
    perms[5] = (st.st_mode & S_IWGRP) ? 'w' : '-';
    perms[6] = (st.st_mode & S_IXGRP) ? 'x' : '-';
    perms[7] = (st.st_mode & S_IROTH) ? 'r' : '-';
    perms[8] = (st.st_mode & S_IWOTH) ? 'w' : '-';
    perms[9] = (st.st_mode & S_IXOTH) ? 'x' : '-';
    perms[10] = '\0';

    // Owner and group names
    struct passwd* pw = getpwuid(st.st_uid);
    struct group*  gr = getgrgid(st.st_gid);
    std::string owner = pw ? pw->pw_name : std::to_string(st.st_uid);
    std::string group = gr ? gr->gr_name : std::to_string(st.st_gid);

    // Modification time
    char timebuf[32];
    struct tm* tm_info = localtime(&st.st_mtime);
    strftime(timebuf, sizeof(timebuf), "%b %d %H:%M", tm_info);

    // Assemble the line
    char buf[512];
    snprintf(buf, sizeof(buf), "%s %3ld %-8s %-8s %8lld %s %s",
        perms,
        (long)st.st_nlink,
        owner.c_str(),
        group.c_str(),
        (long long)st.st_size,
        timebuf,
        entry.path().filename().c_str()
    );
    return std::string(buf);
}

// =============================================================================
// PASSIVE MODE: Create a listening socket on a random port
//
// In PASV mode:
//   1. Server opens a new TCP socket and listens on a random port
//   2. Server tells client the IP:PORT via "227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)"
//   3. Client connects to that IP:PORT for data transfer
//   4. Server accept()s that connection → data socket
//
// The port encoding: port = p1*256 + p2
// =============================================================================
int create_pasv_socket(int ctrl_sock, int& pasv_port) {
    // Create a new TCP socket for data
    int pasv_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (pasv_sock < 0) return -1;

    int opt = 1;
    setsockopt(pasv_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = 0; // Let OS pick a free port

    if (bind(pasv_sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(pasv_sock);
        return -1;
    }
    if (listen(pasv_sock, 1) < 0) {
        close(pasv_sock);
        return -1;
    }

    // Discover which port was assigned
    socklen_t len = sizeof(addr);
    getsockname(pasv_sock, (struct sockaddr*)&addr, &len);
    pasv_port = ntohs(addr.sin_port);

    // Get server's IP from the control connection's local address
    struct sockaddr_in local{};
    socklen_t llen = sizeof(local);
    getsockname(ctrl_sock, (struct sockaddr*)&local, &llen);
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &local.sin_addr, ip, sizeof(ip));

    // Replace dots with commas for FTP PASV response format
    std::string ip_str(ip);
    for (char& c : ip_str) if (c == '.') c = ',';

    // Port split: high byte and low byte
    int p1 = pasv_port >> 8;
    int p2 = pasv_port & 0xFF;

    send_response(ctrl_sock,
        "227 Entering Passive Mode (" + ip_str + "," +
        std::to_string(p1) + "," + std::to_string(p2) + ")"
    );

    return pasv_sock;
}

// =============================================================================
// DATA TRANSFER: Accept the client's data connection on the PASV socket
// Returns the connected data socket fd, or -1 on failure
// =============================================================================
int accept_data_connection(int pasv_sock) {
    struct sockaddr_in client_addr{};
    socklen_t len = sizeof(client_addr);
    int data_sock = accept(pasv_sock, (struct sockaddr*)&client_addr, &len);
    close(pasv_sock); // We only need one connection; close the listener
    return data_sock;
}

// =============================================================================
// COMMAND: LIST — Send a directory listing over the data connection
// =============================================================================
void cmd_list(int ctrl_sock, int pasv_sock, const fs::path& cwd) {
    int data_sock = accept_data_connection(pasv_sock);
    if (data_sock < 0) {
        send_response(ctrl_sock, "425 Can't open data connection.");
        return;
    }

    send_response(ctrl_sock, "150 Opening data connection for directory list.");

    std::error_code ec;
    for (auto& entry : fs::directory_iterator(cwd, ec)) {
        std::string line = format_list_entry(entry) + "\r\n";
        send(data_sock, line.c_str(), line.size(), 0);
    }

    close(data_sock);
    send_response(ctrl_sock, "226 Transfer complete.");
}

// =============================================================================
// COMMAND: RETR — Send a file to the client over the data connection
// =============================================================================
void cmd_retr(int ctrl_sock, int pasv_sock, const fs::path& cwd, const std::string& filename) {
    fs::path filepath = safe_path(cwd, filename);

    if (!fs::exists(filepath) || fs::is_directory(filepath)) {
        close(pasv_sock);
        send_response(ctrl_sock, "550 File not found.");
        return;
    }

    int data_sock = accept_data_connection(pasv_sock);
    if (data_sock < 0) {
        send_response(ctrl_sock, "425 Can't open data connection.");
        return;
    }

    send_response(ctrl_sock, "150 Opening data connection for file transfer.");

    std::ifstream file(filepath, std::ios::binary);
    if (!file) {
        close(data_sock);
        send_response(ctrl_sock, "550 Failed to open file.");
        return;
    }

    // Stream file in chunks
    char buf[BUFFER_SIZE];
    while (file.read(buf, sizeof(buf)) || file.gcount() > 0) {
        send(data_sock, buf, file.gcount(), 0);
    }

    close(data_sock);
    send_response(ctrl_sock, "226 Transfer complete.");
}

// =============================================================================
// COMMAND: STOR — Receive a file from the client over the data connection
// =============================================================================
void cmd_stor(int ctrl_sock, int pasv_sock, const fs::path& cwd, const std::string& filename) {
    fs::path filepath = safe_path(cwd, filename);

    int data_sock = accept_data_connection(pasv_sock);
    if (data_sock < 0) {
        send_response(ctrl_sock, "425 Can't open data connection.");
        return;
    }

    send_response(ctrl_sock, "150 Opening data connection for file upload.");

    std::ofstream file(filepath, std::ios::binary | std::ios::trunc);
    if (!file) {
        close(data_sock);
        send_response(ctrl_sock, "550 Failed to create file.");
        return;
    }

    char buf[BUFFER_SIZE];
    int n;
    while ((n = recv(data_sock, buf, sizeof(buf), 0)) > 0) {
        file.write(buf, n);
    }

    close(data_sock);
    send_response(ctrl_sock, "226 Transfer complete.");
}

// =============================================================================
// CLIENT SESSION: This function runs in its own thread for each connected client
//
// FTP Session lifecycle:
//   1. Send 220 greeting
//   2. Wait for USER → PASS (authentication)
//   3. Loop: receive commands, dispatch handlers
//   4. QUIT or disconnect ends the session
// =============================================================================
void handle_client(int ctrl_sock) {
    // --- State for this session ---
    bool authenticated = false;
    bool user_ok       = false;      // USER command accepted, waiting for PASS
    fs::path cwd       = ROOT_DIR;   // Current working directory
    int pasv_sock      = -1;         // Passive data socket (-1 = not set)

    // Greet the client
    send_response(ctrl_sock, "220 Welcome to Educational FTP Server (RFC 959 subset)");

    // -------------------------------------------------------------------------
    // MAIN COMMAND LOOP
    // Each iteration reads one FTP command line and dispatches it
    // -------------------------------------------------------------------------
    while (true) {
        std::string line = read_line(ctrl_sock);
        if (line.empty()) break; // Client disconnected

        auto [cmd, arg] = parse_command(line);

        std::cout << "[client:" << ctrl_sock << "] CMD: " << cmd;
        if (!arg.empty()) std::cout << " ARG: " << arg;
        std::cout << "\n";

        // ---- QUIT — end session cleanly ----
        if (cmd == "QUIT") {
            send_response(ctrl_sock, "221 Goodbye.");
            break;
        }

        // ---- USER — accept username ----
        if (cmd == "USER") {
            user_ok       = (arg == FTP_USER);
            authenticated = false;
            send_response(ctrl_sock, user_ok
                ? "331 Username OK, need password."
                : "530 Invalid username.");
            continue;
        }

        // ---- PASS — verify password ----
        if (cmd == "PASS") {
            if (!user_ok) {
                send_response(ctrl_sock, "503 Login with USER first.");
            } else if (arg == FTP_PASS) {
                authenticated = true;
                send_response(ctrl_sock, "230 Login successful.");
            } else {
                authenticated = false;
                send_response(ctrl_sock, "530 Wrong password.");
            }
            continue;
        }

        // ---- All commands below require authentication ----
        if (!authenticated) {
            send_response(ctrl_sock, "530 Not logged in.");
            continue;
        }

        // ---- SYST — return system type ----
        if (cmd == "SYST") {
            send_response(ctrl_sock, "215 UNIX Type: L8");
            continue;
        }

        // ---- TYPE — set transfer type (we accept but only do binary) ----
        if (cmd == "TYPE") {
            send_response(ctrl_sock, "200 Type set to " + arg);
            continue;
        }

        // ---- PWD — print working directory ----
        // FTP paths are relative to ROOT_DIR, shown as absolute FTP paths
        if (cmd == "PWD") {
            // Compute FTP-style path: strip ROOT_DIR prefix, add leading /
            std::string ftp_path = "/" + fs::relative(cwd, ROOT_DIR).string();
            if (ftp_path == "/.") ftp_path = "/"; // Root directory edge case
            send_response(ctrl_sock, "257 \"" + ftp_path + "\" is current directory.");
            continue;
        }

        // ---- CWD — change working directory ----
        if (cmd == "CWD") {
            fs::path newdir = safe_path(cwd, arg);
            if (fs::is_directory(newdir)) {
                cwd = newdir;
                send_response(ctrl_sock, "250 Directory changed.");
            } else {
                send_response(ctrl_sock, "550 Directory not found.");
            }
            continue;
        }

        // ---- CDUP — go up one directory (same as CWD ..) ----
        if (cmd == "CDUP") {
            fs::path newdir = safe_path(cwd, "..");
            if (fs::is_directory(newdir)) {
                cwd = newdir;
                send_response(ctrl_sock, "250 Directory changed.");
            } else {
                send_response(ctrl_sock, "550 Cannot go up.");
            }
            continue;
        }

        // ---- PASV — enter passive mode, open data listener ----
        //
        // The client will later connect to the returned host:port.
        // We store the listening socket in pasv_sock for the next
        // data transfer command (LIST / RETR / STOR).
        if (cmd == "PASV") {
            if (pasv_sock >= 0) close(pasv_sock); // Close stale PASV socket
            int pasv_port = 0;
            pasv_sock = create_pasv_socket(ctrl_sock, pasv_port);
            if (pasv_sock < 0)
                send_response(ctrl_sock, "425 Cannot open passive socket.");
            // 227 response already sent inside create_pasv_socket()
            continue;
        }

        // ---- LIST — directory listing ----
        if (cmd == "LIST") {
            if (pasv_sock < 0) {
                send_response(ctrl_sock, "425 Use PASV first.");
                continue;
            }
            cmd_list(ctrl_sock, pasv_sock, cwd);
            pasv_sock = -1; // Consumed; must call PASV again for next transfer
            continue;
        }

        // ---- RETR — download a file ----
        if (cmd == "RETR") {
            if (pasv_sock < 0) {
                send_response(ctrl_sock, "425 Use PASV first.");
                continue;
            }
            cmd_retr(ctrl_sock, pasv_sock, cwd, arg);
            pasv_sock = -1;
            continue;
        }

        // ---- STOR — upload a file ----
        if (cmd == "STOR") {
            if (pasv_sock < 0) {
                send_response(ctrl_sock, "425 Use PASV first.");
                continue;
            }
            cmd_stor(ctrl_sock, pasv_sock, cwd, arg);
            pasv_sock = -1;
            continue;
        }

        // ---- SIZE — return file size (many clients request this) ----
        if (cmd == "SIZE") {
            fs::path fp = safe_path(cwd, arg);
            std::error_code ec;
            auto sz = fs::file_size(fp, ec);
            if (!ec)
                send_response(ctrl_sock, "213 " + std::to_string(sz));
            else
                send_response(ctrl_sock, "550 File not found.");
            continue;
        }

        // ---- MKD — make directory ----
        if (cmd == "MKD") {
            fs::path newdir = safe_path(cwd, arg);
            std::error_code ec;
            if (fs::create_directory(newdir, ec))
                send_response(ctrl_sock, "257 \"" + arg + "\" directory created.");
            else
                send_response(ctrl_sock, "550 Failed to create directory.");
            continue;
        }

        // ---- DELE — delete a file ----
        if (cmd == "DELE") {
            fs::path fp = safe_path(cwd, arg);
            std::error_code ec;
            if (fs::remove(fp, ec))
                send_response(ctrl_sock, "250 File deleted.");
            else
                send_response(ctrl_sock, "550 Delete failed.");
            continue;
        }

        // ---- NOOP — keep-alive ping from client ----
        if (cmd == "NOOP") {
            send_response(ctrl_sock, "200 OK");
            continue;
        }

        // ---- Unknown command ----
        send_response(ctrl_sock, "502 Command not implemented: " + cmd);
    }

    // Clean up any open PASV socket
    if (pasv_sock >= 0) close(pasv_sock);
    close(ctrl_sock);
    std::cout << "[client:" << ctrl_sock << "] Session ended.\n";
}

// =============================================================================
// MAIN — Set up the control socket and accept client connections
//
// Architecture:
//   main thread: socket() → bind() → listen() → accept() loop
//   per client:  std::thread(handle_client, client_fd)
//
// Each std::thread is detached so it cleans itself up after the session ends.
// =============================================================================
int main() {
    std::cout << "=== Educational FTP Server ===\n";
    std::cout << "Port    : " << FTP_PORT << "\n";
    std::cout << "Root    : " << ROOT_DIR << "\n";
    std::cout << "Login   : " << FTP_USER << " / " << FTP_PASS << "\n\n";

    // -------------------------------------------------------------------------
    // Step 1: Create the TCP control socket
    // AF_INET = IPv4, SOCK_STREAM = TCP, 0 = default protocol
    // -------------------------------------------------------------------------
    int server_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (server_sock < 0) {
        std::cerr << "socket() failed: " << strerror(errno) << "\n";
        return 1;
    }

    // Allow immediate reuse of the port after server restarts
    int opt = 1;
    setsockopt(server_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    // -------------------------------------------------------------------------
    // Step 2: Bind to all interfaces on FTP_PORT
    // -------------------------------------------------------------------------
    struct sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY; // Listen on all network interfaces
    addr.sin_port        = htons(FTP_PORT);

    if (bind(server_sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        std::cerr << "bind() failed: " << strerror(errno) << "\n";
        close(server_sock);
        return 1;
    }

    // -------------------------------------------------------------------------
    // Step 3: Start listening — kernel will queue up to BACKLOG connections
    // -------------------------------------------------------------------------
    if (listen(server_sock, BACKLOG) < 0) {
        std::cerr << "listen() failed: " << strerror(errno) << "\n";
        close(server_sock);
        return 1;
    }

    std::cout << "Listening on port " << FTP_PORT << "...\n\n";

    // -------------------------------------------------------------------------
    // Step 4: Accept loop — each client gets its own thread
    // -------------------------------------------------------------------------
    while (true) {
        struct sockaddr_in client_addr{};
        socklen_t client_len = sizeof(client_addr);

        // accept() blocks until a client connects; returns a new socket fd
        int client_sock = accept(server_sock, (struct sockaddr*)&client_addr, &client_len);
        if (client_sock < 0) {
            std::cerr << "accept() failed: " << strerror(errno) << "\n";
            continue;
        }

        char client_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &client_addr.sin_addr, client_ip, sizeof(client_ip));
        std::cout << "[+] New connection from " << client_ip
                  << " (fd=" << client_sock << ")\n";

        // Spawn a thread for this client and detach it
        // detach() means the thread manages its own lifetime
        std::thread(handle_client, client_sock).detach();
    }

    close(server_sock);
    return 0;
}

// =============================================================================
// HOW TO TEST
// =============================================================================
//
// 1. Compile:
//      g++ ftp_server.cpp -o ftp_server -pthread -std=c++17
//
// 2. Run (from the directory you want to serve):
//      ./ftp_server
//
// 3. Connect via command-line ftp (use passive mode):
//      ftp -p localhost 2121
//      Name: user
//      Password: pass
//      ftp> ls
//      ftp> get somefile.txt
//      ftp> put upload.txt
//      ftp> pwd
//      ftp> cd subdir
//      ftp> quit
//
// 4. Connect via lftp (handles PASV automatically):
//      lftp -u user,pass -p 2121 localhost
//      lftp> ls
//      lftp> get file.txt
//      lftp> put upload.txt
//      lftp> bye
//
// 5. Connect via FileZilla:
//      Host:     localhost  (or 127.0.0.1)
//      Port:     2121
//      Protocol: FTP (plain, no TLS)
//      Logon:    Normal
//      User:     user
//      Pass:     pass
//      Transfer mode: Passive (in Transfer → Transfer Mode)
//
// =============================================================================
// KEY CONCEPTS ILLUSTRATED IN THIS CODE
// =============================================================================
//
// CONTROL CONNECTION (port 2121):
//   - Persistent TCP connection for the whole session
//   - Text-based: client sends "RETR file.txt\r\n"
//   - Server replies with numeric codes: "150 ...", "226 ..."
//
// DATA CONNECTION (PASV):
//   - A SEPARATE TCP connection opened just for transferring data
//   - Created fresh for each LIST / RETR / STOR command
//   - In PASV mode: server opens a listener, client connects to it
//   - Contrast with PORT (active) mode: client opens a listener instead
//
// MULTITHREADING:
//   - Each accepted client gets its own std::thread
//   - Threads share no mutable state → no locking needed here
//   - detach() lets threads outlive the main thread's loop iteration
//
// FTP RESPONSE CODES (RFC 959):
//   1xx - Positive Preliminary (action started, send more commands)
//   2xx - Positive Completion  (action done)
//   3xx - Positive Intermediate (need more info, e.g., password)
//   4xx - Transient Negative   (try again later)
//   5xx - Permanent Negative   (don't retry)
// =============================================================================