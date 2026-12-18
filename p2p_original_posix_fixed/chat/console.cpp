// console.cpp - thread-safe command line (Member 3: Umer Shahzad)
#include "console.hpp"

#include <poll.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>

namespace p2p::ui {

std::string utf8PopBack(std::string s) {
    if (s.empty()) return s;
    size_t i = s.size() - 1;
    while (i > 0 && (static_cast<uint8_t>(s[i]) & 0xC0) == 0x80) i--;   // skip continuation bytes
    s.erase(i);
    return s;
}

bool parseCommandLine(const std::string& line, std::string& cmd, std::string& args) {
    if (line.empty() || line[0] != '/') return false;
    size_t sp = line.find(' ');
    cmd = line.substr(0, sp);
    args = (sp == std::string::npos) ? std::string() : line.substr(sp + 1);
    size_t a = 0;
    while (a < args.size() && args[a] == ' ') a++;
    args.erase(0, a);
    return true;
}

namespace {
void writeAll(const std::string& s) {
    const char* p = s.data();
    size_t left = s.size();
    while (left > 0) {
        ssize_t n = ::write(STDOUT_FILENO, p, left);
        if (n <= 0) return;
        p += n;
        left -= static_cast<size_t>(n);
    }
}
}  // namespace

Console::Console(std::string prompt) : prompt_(std::move(prompt)) {
    interactive_ = ::isatty(STDIN_FILENO) && ::isatty(STDOUT_FILENO);
}

Console::~Console() {
    if (raw_active_) ::tcsetattr(STDIN_FILENO, TCSANOW, &saved_);
}

void Console::registerCommand(const std::string& name, const std::string& help, Handler handler) {
    std::lock_guard<std::mutex> lock(mu_);
    commands_.push_back(Command{name, help, std::move(handler)});
}

void Console::setDefaultHandler(Handler handler) {
    std::lock_guard<std::mutex> lock(mu_);
    default_handler_ = std::move(handler);
}

std::string Console::helpText() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::string s = "Commands:\n";
    for (const Command& c : commands_) {
        s += "  " + c.name;
        if (c.name.size() < 22) s += std::string(22 - c.name.size(), ' ');
        s += " " + c.help + "\n";
    }
    if (default_handler_) s += "  (plain text)           same as /chat <text>\n";
    return s;
}

void Console::redrawLocked() {
    writeAll("\r\033[K" + prompt_ + buf_);
}

void Console::print(const std::string& line) {
    std::lock_guard<std::mutex> lock(mu_);
    if (raw_active_) {
        writeAll("\r\033[K" + line + "\n" + prompt_ + buf_);     // erase prompt line, print, redraw what the user typed
    } else {
        std::fputs(line.c_str(), stdout);
        std::fputc('\n', stdout);
        std::fflush(stdout);
    }
}

void Console::dispatch(const std::string& raw_line) {
    std::string line = raw_line;
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
    size_t a = 0;
    while (a < line.size() && line[a] == ' ') a++;
    line.erase(0, a);
    if (line.empty()) return;

    std::string cmd, args;
    Handler handler;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (parseCommandLine(line, cmd, args)) {
            for (const Command& c : commands_)
                if (c.name == cmd) { handler = c.handler; found = true; break; }
        } else if (default_handler_) {
            handler = default_handler_;
            args = line;
            found = true;
        }
    }
    if (!found) { print("Unknown command: " + cmd + "   (type /help)"); return; }
    try{handler(args);}catch(const std::exception& e){print(std::string("command error: ")+e.what());} // no console lock
}

void Console::run() {
    if (interactive_) runInteractive(); else runLines();
}

void Console::runLines() {
    std::string pending;
    char chunk[1024];
    while (!stopRequested()) {
        pollfd p{STDIN_FILENO, POLLIN, 0};
        int r = ::poll(&p, 1, 100);
        if (r <= 0) continue;
        ssize_t n = ::read(STDIN_FILENO, chunk, sizeof chunk);
        if (n <= 0) break;                                       // EOF: stop after the lines already read
        pending.append(chunk, static_cast<size_t>(n));
        if(pending.size()>8192){pending.clear();print("command too long");continue;}
        size_t nl;
        while ((nl = pending.find('\n')) != std::string::npos) {
            std::string line = pending.substr(0, nl);
            pending.erase(0, nl + 1);
            dispatch(line);
            if (stopRequested()) return;
        }
    }
    if (!pending.empty() && !stopRequested()) dispatch(pending);
}

void Console::runInteractive() {
    if (::tcgetattr(STDIN_FILENO, &saved_) != 0) { runLines(); return; }
    termios raw = saved_;
    raw.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO | ISIG));   // we echo ourselves; Ctrl-C arrives as byte 0x03
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        ::tcsetattr(STDIN_FILENO, TCSANOW, &raw);
        raw_active_ = true;
        redrawLocked();
    }

    size_t hist_pos = 0;               // == history_.size() means "the line being typed"
    int esc = 0;                       // 0 none, 1 after ESC, 2 inside "ESC [" sequence
    std::string saved_line;
    while (!stopRequested()) {
        pollfd p{STDIN_FILENO, POLLIN, 0};
        if (::poll(&p, 1, 100) <= 0) continue;
        uint8_t c = 0;
        if (::read(STDIN_FILENO, &c, 1) != 1) break;

        if (esc == 1) { esc = (c == '[' || c == 'O') ? 2 : 0; continue; }
        if (esc == 2) {
            if (c >= 0x40 && c <= 0x7E) {                        // final byte of the escape sequence
                esc = 0;
                std::lock_guard<std::mutex> lock(mu_);
                if (c == 'A' && hist_pos > 0) {                  // up arrow: older command
                    if (hist_pos == history_.size()) saved_line = buf_;
                    buf_ = history_[--hist_pos];
                    redrawLocked();
                } else if (c == 'B' && hist_pos < history_.size()) {   // down arrow
                    hist_pos++;
                    buf_ = (hist_pos == history_.size()) ? saved_line : history_[hist_pos];
                    redrawLocked();
                }
            }
            continue;
        }
        if (c == 0x1B) { esc = 1; continue; }
        if (c == 0x03) break;                                    // Ctrl-C
        if (c == 0x04) {                                         // Ctrl-D on an empty line quits
            std::lock_guard<std::mutex> lock(mu_);
            if (buf_.empty()) break;
            continue;
        }
        if (c == '\r' || c == '\n') {
            std::string line;
            {
                std::lock_guard<std::mutex> lock(mu_);
                line = buf_;
                buf_.clear();
                writeAll("\r\n");
                if (!line.empty()) {history_.push_back(line);if(history_.size()>256)history_.erase(history_.begin());}
                hist_pos = history_.size();
            }
            dispatch(line);
            std::lock_guard<std::mutex> lock(mu_);
            if (!stopRequested()) redrawLocked();
            continue;
        }
        std::lock_guard<std::mutex> lock(mu_);
        if (c == 0x7F || c == 0x08) {                            // backspace: remove one whole UTF-8 character
            buf_ = utf8PopBack(buf_);
            redrawLocked();
        } else if (c == 0x15) {                                  // Ctrl-U: clear the line
            buf_.clear();
            redrawLocked();
        } else if (c >= 0x20 && buf_.size() < 4096) {            // printable or UTF-8 byte
            buf_.push_back(static_cast<char>(c));
            writeAll(std::string(1, static_cast<char>(c)));      // echo (partial UTF-8 bytes join on the terminal)
        }
    }

    std::lock_guard<std::mutex> lock(mu_);
    ::tcsetattr(STDIN_FILENO, TCSANOW, &saved_);
    raw_active_ = false;
    writeAll("\r\n");
}

}  // namespace p2p::ui
