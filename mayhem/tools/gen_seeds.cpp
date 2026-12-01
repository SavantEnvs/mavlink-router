// Seed generator for the MAVLink stream targets (fuzz_stream, fuzz_ulog, fuzz_binlog).
// Not part of the build: run once to (re)create mayhem/<target>/testsuite/*:
//   clang++ -I modules/mavlink_c_library_v2/ardupilotmega mayhem/tools/gen_seeds.cpp -o /tmp/gen && /tmp/gen mayhem
// Every frame is packed by the MAVLink C library, so it carries a valid CRC.
#include <mavlink.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

typedef std::vector<uint8_t> Bytes;

static void add(Bytes &out, const mavlink_message_t &msg, bool v1 = false)
{
    mavlink_message_t m = msg;
    if (v1) {
        // repack as MAVLink 1 (only for msgid < 256)
        mavlink_status_t *st = mavlink_get_channel_status(MAVLINK_COMM_1);
        st->flags |= MAVLINK_STATUS_FLAG_OUT_MAVLINK1;
        mavlink_finalize_message_chan(&m, msg.sysid, msg.compid, MAVLINK_COMM_1, msg.len, msg.len,
                                      mavlink_get_msg_entry(msg.msgid)->crc_extra);
    }
    uint8_t buf[MAVLINK_MAX_PACKET_LEN];
    uint16_t n = mavlink_msg_to_send_buffer(buf, &m);
    out.insert(out.end(), buf, buf + n);
}

static mavlink_message_t hb(uint8_t sys, uint8_t comp, uint8_t autopilot, uint8_t base_mode = 0)
{
    mavlink_message_t m;
    mavlink_msg_heartbeat_pack(sys, comp, &m, MAV_TYPE_QUADROTOR, autopilot, base_mode, 0, MAV_STATE_ACTIVE);
    return m;
}

static void ulog_frames(Bytes &s, bool acked)
{
    mavlink_message_t m;
    mavlink_msg_command_ack_pack(1, 1, &m, MAV_CMD_LOGGING_START, MAV_RESULT_ACCEPTED, 0, 0, 255, 0);
    add(s, m);
    uint8_t d[249] = {};
    // ULog file header: magic + version + timestamp
    const uint8_t magic[] = {0x55, 0x4C, 0x6F, 0x67, 0x01, 0x12, 0x35, 0x01};
    memcpy(d, magic, 8);
    size_t o = 16;
    auto msg = [&](char type, const char *payload) {
        uint16_t len = strlen(payload);
        d[o] = len & 0xff; d[o + 1] = len >> 8; d[o + 2] = type;
        memcpy(&d[o + 3], payload, len);
        o += 3 + len;
    };
    msg('F', "vehicle_status:uint64_t timestamp;uint8_t arming_state;");
    msg('I', "\x0d" "char[3] sys_namePX4");
    msg('A', "\x00\x00\x01" "vehicle_status");
    uint8_t first = 16;
    if (acked)
        mavlink_msg_logging_data_acked_pack(1, 1, &m, 255, 0, 0, o, first, d);
    else
        mavlink_msg_logging_data_pack(1, 1, &m, 255, 0, 0, o, first, d);
    add(s, m);
    // a data message split across two LOGGING_DATA packets
    uint8_t d2[249] = {};
    const uint8_t data_msg[] = {0x0b, 0x00, 'D', 0x01, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 1};
    memcpy(d2, data_msg, 8);
    mavlink_msg_logging_data_pack(1, 1, &m, 255, 0, 1, 8, 0, d2);
    add(s, m);
    memset(d2, 0, sizeof(d2));
    memcpy(d2, data_msg + 8, sizeof(data_msg) - 8);
    mavlink_msg_logging_data_pack(1, 1, &m, 255, 0, 2, sizeof(data_msg) - 8, 255, d2);
    add(s, m);
    // out-of-order / repeated sequence
    mavlink_msg_logging_data_pack(1, 1, &m, 255, 0, 7, 8, 0, d2);
    add(s, m);
}

static void binlog_frames(Bytes &s)
{
    mavlink_message_t m;
    uint8_t d[200];
    for (int i = 0; i < 200; i++) d[i] = (uint8_t)(0xa3 + i);
    d[0] = 0xa3; d[1] = 0x95; d[2] = 0x80; // ArduPilot DataFlash FMT header bytes
    const uint32_t seqs[] = {0, 1, 2, 5, 3, 0};
    for (uint32_t q : seqs) {
        mavlink_msg_remote_log_data_block_pack(1, 1, &m, 255, 0, q, d);
        add(s, m);
    }
}

static void write(const std::string &dir, const char *name, const Bytes &b)
{
    std::string p = dir + "/" + name;
    FILE *f = fopen(p.c_str(), "wb");
    if (!f) { perror(p.c_str()); return; }
    fwrite(b.data(), 1, b.size(), f);
    fclose(f);
}

int main(int argc, char **argv)
{
    std::string root = argc > 1 ? argv[1] : "mayhem";
    mavlink_message_t m;

    { // ULog: PX4 autopilot heartbeat, LOGGING_START ack, LOGGING_DATA
        Bytes s; add(s, hb(1, 1, MAV_AUTOPILOT_PX4)); ulog_frames(s, false);
        write(root + "/fuzz_ulog/testsuite", "ulog_data", s);
        Bytes a; add(a, hb(1, 1, MAV_AUTOPILOT_PX4), true); ulog_frames(a, true);
        write(root + "/fuzz_ulog/testsuite", "ulog_data_acked_v1hb", a);
        write(root + "/fuzz_stream/testsuite", "auto_px4_ulog", s);
    }
    { // BinLog: ArduPilot heartbeat + REMOTE_LOG_DATA_BLOCKs
        Bytes s; add(s, hb(1, 1, MAV_AUTOPILOT_ARDUPILOTMEGA)); binlog_frames(s);
        write(root + "/fuzz_binlog/testsuite", "binlog_blocks", s);
        Bytes v1; add(v1, hb(1, 1, MAV_AUTOPILOT_ARDUPILOTMEGA), true); binlog_frames(v1);
        write(root + "/fuzz_binlog/testsuite", "binlog_blocks_v1hb", v1);
        write(root + "/fuzz_stream/testsuite", "auto_apm_binlog", s);
    }
    { // generic routing traffic: targeted messages, MAVLink 1 and 2, trimmed payloads
        Bytes s;
        add(s, hb(1, 1, MAV_AUTOPILOT_GENERIC, MAV_MODE_FLAG_SAFETY_ARMED));
        add(s, hb(255, 190, MAV_AUTOPILOT_INVALID), true);
        mavlink_msg_command_long_pack(255, 190, &m, 1, 1, MAV_CMD_REQUEST_MESSAGE, 0, 33, 0, 0, 0, 0, 0, 0);
        add(s, m);
        mavlink_msg_param_request_read_pack(255, 190, &m, 1, 1, "SYSID_THISMAV", -1);
        add(s, m, true);
        mavlink_msg_global_position_int_pack(1, 1, &m, 1000, 473977420, 85455940, 500000, 10000, 0, 0, 0, 9000);
        add(s, m);
        mavlink_msg_statustext_pack(1, 1, &m, MAV_SEVERITY_INFO, "hello", 0, 0);
        add(s, m);
        write(root + "/fuzz_stream/testsuite", "routing_mix", s);
        write(root + "/fuzz_ulog/testsuite", "routing_mix", s);
        write(root + "/fuzz_binlog/testsuite", "routing_mix", s);
    }
    return 0;
}
