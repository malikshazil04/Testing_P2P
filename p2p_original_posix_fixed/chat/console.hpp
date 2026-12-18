#pragma once
/**
 * console.hpp - thread-safe command line (Member 3: Umer Shahzad, FR-24 / FR-25)
 *
 *  - Interactive terminal: raw-mode line editor. A message or event printed from ANY thread while the user is typing
 *    erases the prompt line, prints, then redraws "> " + the text typed so far, so input is never corrupted.
 *  - Pipe / file input (tests, scripts): plain lines, no prompt, no escape codes.
 *  - Commands are registered by name (/chat, /peers, ...), so another member can add /share, /download, /files
 *    without touching this file.
 */
#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <termios.h>
#include <vector>

namespace p2p::ui {

// Remove the last UTF-8 character (backspace). Pure function, unit-tested.
std::string utf8PopBack(std::string s);
// "/msg 0xab12 hello" -> cmd="/msg", args="0xab12 hello". Returns false when the line is not a command.
bool parseCommandLine(const std::string& line, std::string& cmd, std::string& args);

class Console {
public:
    using Handler = std::function<void(const std::string& args)>;

    explicit Console(std::string prompt = "> ");
    ~Console();
    Console(const Console&) = delete;
    Console& operator=(const Console&) = delete;

    void registerCommand(const std::string& name, const std::string& help, Handler handler);
    void setDefaultHandler(Handler handler);            // called for input lines that do not start with '/'
    void setExternalStop(const std::atomic<bool>* flag) { external_stop_ = flag; }   // e.g. set by SIGINT/SIGTERM

    void print(const std::string& line);                // any thread: prints one line without corrupting typed input
    void run();                                         // blocks until /quit, EOF, Ctrl-C/Ctrl-D or quit()
    void quit() { quit_.store(true); }
    bool interactive() const { return interactive_; }
    std::string helpText() const;

private:
    struct Command { std::string name, help; Handler handler; };
    void runInteractive();
    void runLines();
    void dispatch(const std::string& line);
    void redrawLocked();
    bool stopRequested() const { return quit_.load() || (external_stop_ && external_stop_->load()); }

    std::string prompt_;
    bool interactive_ = false;
    bool raw_active_ = false;
    termios saved_{};
    std::atomic<bool> quit_{false};
    const std::atomic<bool>* external_stop_ = nullptr;

    mutable std::mutex mu_;          // protects buf_ and all terminal output
    std::string buf_;                // text typed so far (interactive mode)
    std::vector<std::string> history_;
    std::vector<Command> commands_;  // registration order = /help order
    Handler default_handler_;
};

}  // namespace p2p::ui
