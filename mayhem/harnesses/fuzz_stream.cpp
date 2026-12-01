/*
 * Fuzz harness: a MAVLink byte stream arriving on an endpoint, routed by the
 * mavlink-router Mainloop to the flight-stack log writers.
 *
 * Path: Endpoint::handle_read() -> Endpoint::read_msg() (v1/v2 framing, CRC,
 * target sys/comp extraction, trimmed zeros) -> incoming filters ->
 * Mainloop::route_msg() -> accept_msg() -> LogEndpoint::write_msg() of the
 * logger selected by FUZZ_DIALECT (built three times):
 *   fuzz_stream  MavDialect::Auto (AutoLog picks ULog/BinLog from the first
 *                autopilot heartbeat) + TLog telemetry log
 *   fuzz_ulog    MavDialect::Common        -> ULog (LOGGING_DATA reassembly)
 *   fuzz_binlog  MavDialect::Ardupilotmega -> BinLog (REMOTE_LOG_DATA_BLOCK)
 *
 * The input is the raw byte stream the endpoint reads; nothing is patched
 * (bad CRCs are dropped by the router itself). The optional custom mutator
 * below only helps libFuzzer GENERATE inputs whose frames carry a valid CRC;
 * the target still sees exactly the bytes of the input.
 *
 * State kept across inputs, on purpose:
 *   - the Mainloop singleton and its epoll fd (opened once; Mainloop::open()
 *     refuses a second open). Every per-input object (endpoints, log
 *     endpoints, timeouts) is released through the router's own shutdown path
 *     (request_exit() + loop(), which stops the logger, clears the endpoints
 *     and frees every Timeout without waiting on epoll).
 *   - the log directory: created once under $TMPDIR and emptied before every
 *     input, so log file numbering and contents depend only on the input.
 * De-duplication is left off: it is keyed on wall-clock time, so it would make
 * an input's result depend on host speed.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>

#include "common/log.h"
#include "common/mavlink.h"
#include "endpoint.h"
#include "logendpoint.h"
#include "mainloop.h"

#ifndef FUZZ_DIALECT
#define FUZZ_DIALECT Auto
#endif
#ifndef FUZZ_TLOG
#define FUZZ_TLOG 0
#endif

namespace {

class FuzzEndpoint : public Endpoint {
public:
    FuzzEndpoint(const uint8_t *data, size_t size)
        : Endpoint{"Fuzz", "fuzz"}
        , _data(data)
        , _size(size)
    {
        fd = ::open("/dev/null", O_RDONLY | O_CLOEXEC); // read_msg() rejects fd < 0
    }

    int write_msg(const struct buffer *pbuf) override { return pbuf->len; }
    int flush_pending_msgs() override { return -ENOSYS; }

    ssize_t _read_msg(uint8_t *buf, size_t len) override
    {
        size_t n = _size - _off;
        if (n > len) {
            n = len;
        }
        memcpy(buf, _data + _off, n);
        _off += n;
        return n;
    }

    bool drained() const { return _off >= _size; }

private:
    const uint8_t *_data;
    size_t _size;
    size_t _off = 0;
};

std::string g_logs_dir;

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
    Log::open(Log::Backend::STDERR);
    Log::set_max_level(Log::Level::ERROR);

    const char *tmp = getenv("TMPDIR");
    std::string tmpl = std::string(tmp && *tmp ? tmp : "/tmp") + "/mavlink-fuzz-logs-XXXXXX";
    char *dir = mkdtemp(&tmpl[0]);
    if (!dir) {
        perror("mkdtemp");
        abort();
    }
    g_logs_dir = dir;

    Mainloop &ml = Mainloop::init();
    if (ml.open() < 0) {
        abort();
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Mainloop &ml = Mainloop::get_instance();
    empty_dir(g_logs_dir);

    Configuration config{};
    config.tcp_port = 0; // no TCP server socket
    config.dedup_period_ms = 0;
    config.sniffer_sysid = 0;
    config.log_config.logs_dir = g_logs_dir;
    config.log_config.log_mode = LogMode::always;
    config.log_config.mavlink_dialect = LogOptions::MavDialect::FUZZ_DIALECT;
    config.log_config.log_telemetry = FUZZ_TLOG;
    config.log_config.min_free_space = 0;
    config.log_config.max_log_files = 0;
    if (!ml.add_endpoints(config)) {
        abort();
    }

    {
        FuzzEndpoint ep(data, size);
        // Every read pulls at least one new byte while input remains; bound the
        // loop anyway so a router that stops consuming is not an endless loop.
        for (size_t i = 0; i < 2 * size + 64; i++) {
            int r = ep.handle_read();
            if (r < 0) {
                break;
            }
            if (ep.drained() && r == 0) {
                // drain whatever is still buffered in rx_buf
                for (int k = 0; k < 64 && ep.handle_read() > 0; k++) {
                }
                break;
            }
        }
    }

    // The router's own shutdown: stop logger, clear endpoints, free timeouts.
    ml.request_exit(0);
    ml.loop();
    return 0;
}

#ifdef FUZZ_CRC_MUTATOR
// weak: the -standalone reproducer has no libFuzzer runtime (and never calls the mutator)
extern "C" __attribute__((weak)) size_t LLVMFuzzerMutate(uint8_t *data, size_t size, size_t max_size);

// Mutate, then recompute the CRC of every complete frame whose msgid is known,
// so mutations to headers/payloads are not all discarded at the CRC check.
extern "C" size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size,
                                          unsigned int seed)
{
    size = LLVMFuzzerMutate(data, size, max_size);
    if (seed % 8 == 0) {
        return size; // keep some raw (unfixed) mutations
    }
    size_t i = 0;
    while (i < size) {
        size_t hdr_len, total;
        uint32_t msgid;
        if (data[i] == MAVLINK_STX && i + 10 <= size) {
            hdr_len = 10;
            msgid = data[i + 7] | (data[i + 8] << 8) | ((uint32_t)data[i + 9] << 16);
        } else if (data[i] == MAVLINK_STX_MAVLINK1 && i + 6 <= size) {
            hdr_len = 6;
            msgid = data[i + 5];
        } else {
            i++;
            continue;
        }
        size_t payload_len = data[i + 1];
        total = hdr_len + payload_len + 2;
        if (hdr_len == 10 && (data[i + 2] & MAVLINK_IFLAG_SIGNED)) {
            total += MAVLINK_SIGNATURE_BLOCK_LEN;
        }
        const mavlink_msg_entry_t *e = mavlink_get_msg_entry(msgid);
        if (!e || i + hdr_len + payload_len + 2 > size) {
            i++;
            continue;
        }
        uint16_t crc = crc_calculate(&data[i + 1], hdr_len + payload_len - 1);
        crc_accumulate(e->crc_extra, &crc);
        data[i + hdr_len + payload_len] = crc & 0xff;
        data[i + hdr_len + payload_len + 1] = crc >> 8;
        i += total;
    }
    return size;
}
#endif
