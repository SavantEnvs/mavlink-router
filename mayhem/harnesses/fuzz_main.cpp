/*
 * Fuzz harness: mavlink-routerd's own main(), compiled from src/main.cpp with
 * -Dmain=router_main, so the input reaches the daemon's real startup path:
 * pre_parse_argv -> parse_conf_files (ConfFile::parse + parse_confs with the
 * General/UartEndpoint/UdpEndpoint/TcpEndpoint option tables and every
 * ConfFile::parse_* helper, validate_config, find_next_udp_port) ->
 * parse_argv -> Mainloop::add_endpoints (UdpEndpoint/TcpEndpoint/UartEndpoint
 * setup + open, incl. open_ipv6/open_ipv4, group linking, log endpoint).
 *
 *   fuzz_config  input = a configuration file, run as
 *                `mavlink-routerd -d <empty dir> -c <input> -t 0 -l <scratch logs>`
 *   fuzz_cli     input = command-line arguments separated by NUL bytes, run as
 *                `mavlink-routerd -d <empty dir> <args...> -t 0 -l <scratch logs>`
 *
 * `-t 0` disables the TCP server listener (a listening socket the router never
 * closes would make later inputs fail to bind). `-l <scratch logs>` pins the
 * log directory to the harness's own scratch dir, emptied before every input:
 * parse_argv runs after parse_conf_files and the last -l wins, so neither a
 * config `[General] Log=` nor an input `-l` can make LogEndpoint create
 * directories or write/chmod/delete log files elsewhere on the host. The fixed
 * options go LAST on purpose: if the input itself ends option parsing (`--`)
 * or swallows them as an option argument, the trailing `-t`/`-l`/dir become
 * positional endpoints that parse_argv rejects ("Invalid argument for UDP
 * port"), so main() returns before add_endpoints opens anything. Before calling main the
 * harness asks the Mainloop to exit, so main() returns from Mainloop::loop()
 * right away through the router's own shutdown path (stop logger, clear
 * endpoints, free timeouts) instead of serving forever.
 *
 * State reset per input: getopt (optind = 0), the Mainloop singleton
 * (teardown + the epoll fd main() opened), the global log level a config
 * file can change, Endpoint::sniffer_sysid.
 *
 * connect(2) is mocked to fail with ECONNREFUSED: a TCP client endpoint does a
 * blocking connect() to the configured address, which would make the result
 * depend on the network. TcpEndpoint's reconnect handling still runs.
 *
 * The terminal calls of a UART endpoint (ioctl TCGETS2/TCSETS2/TCFLSH/
 * TIOCGSERIAL/TIOCSSERIAL, tcgetattr/tcsetattr from reset_uart) are mocked too,
 * so a `Device=`/positional device never changes a real tty's settings (baud,
 * flow control, termios), which would outlive the input. They keep the
 * kernel's contract for what reaches them: a non-character-device fd fails
 * with ENOTTY, a character device succeeds (the zeroed "get" buffers stay as is), so
 * UartEndpoint::open/set_speed/set_flow_control still run their full paths.
 */
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

// struct termios2 for TCGETS2/TCSETS2; <termios.h> can't be included with it
// (see src/common/xtermios.h), so the termios mocks below take void *.
#include <asm/termbits.h>

#include <string>
#include <vector>

#include "common/log.h"
#include "endpoint.h"
#include "mainloop.h"

int router_main(int argc, char *argv[]);

extern "C" int connect(int, const struct sockaddr *, socklen_t)
{
    errno = ECONNREFUSED;
    return -1;
}

namespace {
// ENOTTY unless fd is a character device, like the kernel for a regular file,
// pipe or socket; never touches the device itself.
bool fake_tty(int fd)
{
    struct stat st;
    if (fstat(fd, &st) == -1) {
        return false; // errno = EBADF
    }
    if (!S_ISCHR(st.st_mode)) {
        errno = ENOTTY;
        return false;
    }
    return true;
}
} // namespace

extern "C" int ioctl(int fd, unsigned long req, ...) __THROW
{
    va_list ap;
    va_start(ap, req);
    void *arg = va_arg(ap, void *);
    va_end(ap);

    switch (req) {
    case TCGETS2:
    case TCSETS2:
    case TCFLSH:
    case TIOCGSERIAL:
    case TIOCSSERIAL:
        // Every caller zero-initialises the struct it reads into
        // (bzero(&tc) before TCGETS2; TIOCGSERIAL's result only feeds the
        // mocked TIOCSSERIAL), so a successful "get" leaves it as is.
        return fake_tty(fd) ? 0 : -1;
    default:
        return (int)syscall(SYS_ioctl, fd, req, arg);
    }
}

// reset_uart() (src/common/xtermios.cpp) reads into a `struct termios tc = {}`.
extern "C" int tcgetattr(int fd, void *)
{
    return fake_tty(fd) ? 0 : -1;
}

extern "C" int tcsetattr(int fd, int, const void *)
{
    return fake_tty(fd) ? 0 : -1;
}

namespace {
std::string g_tmp, g_conf_dir, g_conf_file, g_logs_dir;

void empty_dir(const std::string &dir)
{
    DIR *d = opendir(dir.c_str());
    if (!d) {
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != nullptr) {
        if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) {
            continue;
        }
        std::string p = dir + "/" + ent->d_name;
        unlink(p.c_str());
    }
    closedir(d);
}
} // namespace

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    const char *tmp = getenv("TMPDIR");
    std::string tmpl = std::string(tmp && *tmp ? tmp : "/tmp") + "/mavlink-fuzz-main-XXXXXX";
    char *dir = mkdtemp(&tmpl[0]);
    if (!dir) {
        perror("mkdtemp");
        abort();
    }
    g_tmp = dir;
    g_conf_dir = g_tmp + "/conf.d"; // stays empty
    g_conf_file = g_tmp + "/main.conf";
    g_logs_dir = g_tmp + "/logs";
    mkdir(g_conf_dir.c_str(), 0700);
    mkdir(g_logs_dir.c_str(), 0700);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // LogEndpoint marks files read-only and deletes old ones: start each input
    // from an empty log directory.
    empty_dir(g_logs_dir);
    std::vector<std::string> args = {"mavlink-routerd", "-d", g_conf_dir};

#ifdef FUZZ_CLI
    // NUL-separated argv; mavlink-routerd's argv never holds more than a few
    // dozen options, bound it like a shell's argument list would be.
    size_t start = 0;
    for (size_t i = 0; i <= size && args.size() < 64; i++) {
        if (i == size || data[i] == '\0') {
            args.emplace_back((const char *)data + start, i - start);
            start = i + 1;
        }
    }
#else
    FILE *f = fopen(g_conf_file.c_str(), "wb");
    if (!f) {
        abort();
    }
    if (size && fwrite(data, 1, size, f) != size) {
        abort();
    }
    fclose(f);
    args.push_back("-c");
    args.push_back(g_conf_file);
#endif
    args.push_back("-t");
    args.push_back("0");
    args.push_back("-l");
    args.push_back(g_logs_dir);

    std::vector<char *> argv;
    for (auto &a : args) {
        argv.push_back(&a[0]);
    }
    argv.push_back(nullptr);

    optind = 0; // full getopt re-initialisation (GNU)
    opterr = 0;
    Log::set_max_level(Log::Level::ERROR);
    Endpoint::sniffer_sysid = 0;
    Mainloop::instance().request_exit(0);

    router_main((int)argv.size() - 1, argv.data());

    Mainloop &ml = Mainloop::instance();
    if (ml.epollfd != -1) {
        // main() bailed out between open() and loop() (e.g. add_endpoints
        // failed): run the router's shutdown path to free what it created.
        ml.request_exit(0);
        ml.loop();
        close(ml.epollfd);
        ml.epollfd = -1;
    }
    Mainloop::teardown();
    return 0;
}
