// g++ -std=c++11 -O2 -pthread capture/cm_capture.cpp -o capture/cm_capture common/BOBHash32.cpp -lpcap
// sudo ./capture/cm_capture s1 results/test_s1.csv s1-eth1

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <thread>
#include <mutex>
#include <atomic>
#include <csignal>
#include <cstring>
#include <cstdlib>
#include <cstdint>

#include <pcap.h>
#include <netinet/ip.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "../sketch/CM.h"

using namespace std;

// CM 深度：当前使用模板参数，编译时固定为 2
const int CM_DEPTH = 2;

// 五元组长度：源IP(4)+目的IP(4)+协议(1)+源端口(2)+目的端口(2)
const int KEY_LENGTH = 13;

// 一个交换机共享一个独立 CM Sketch
CMSketch<KEY_LENGTH, CM_DEPTH>* cm = nullptr;

// 多个接口线程共享 Sketch，需要互斥锁
mutex cm_mutex;

// 程序运行状态
atomic<bool> running(true);

// 抓包统计
atomic<unsigned long long> raw_packet_count(0);
atomic<unsigned long long> parsed_packet_count(0);
atomic<unsigned long long> parse_fail_count(0);
atomic<unsigned long long> insert_count(0);

// 信号处理
void stopHandler(int sig)
{
    running.store(false);
}


// 提取 IPv4 TCP/UDP 五元组
bool extractKey(
    const u_char* packet,
    int caplen,
    uint8_t* key
) {

    // Ethernet 头至少 14 字节
    if (caplen < 14)
        return false;

    int offset = 14;

    uint16_t etherType;

    memcpy(
        &etherType,
        packet + 12,
        2
    );

    etherType = ntohs(etherType);

    // 支持单层 VLAN
    if (etherType == 0x8100 || etherType == 0x88a8) {

        if (caplen < 18)
            return false;

        memcpy(
            &etherType,
            packet + 16,
            2
        );

        etherType = ntohs(etherType);

        offset += 4;
    }

    // 只处理 IPv4
    if (etherType != 0x0800)
        return false;

    // IPv4 固定头至少 20 字节
    if (caplen < offset + 20)
        return false;

    struct ip iph;

    memcpy(
        &iph,
        packet + offset,
        sizeof(struct ip)
    );

    if (iph.ip_v != 4)
        return false;

    int ip_len = iph.ip_hl * 4;

    if (ip_len < 20)
        return false;

    if (caplen < offset + ip_len)
        return false;

    // 只处理 TCP 和 UDP
    if (iph.ip_p != IPPROTO_TCP &&
        iph.ip_p != IPPROTO_UDP)
        return false;

    // 当前版本不进行 IP 分片重组
    if (ntohs(iph.ip_off) & 0x3fff)
        return false;

    // 至少需要读取 TCP/UDP 的源端口和目的端口
    if (caplen < offset + ip_len + 4)
        return false;

    // 源 IPv4 地址
    memcpy(
        key,
        &iph.ip_src.s_addr,
        4
    );

    // 目的 IPv4 地址
    memcpy(
        key + 4,
        &iph.ip_dst.s_addr,
        4
    );

    // 协议号
    key[8] = iph.ip_p;

    // 源端口和目的端口
    memcpy(
        key + 9,
        packet + offset + ip_len,
        4
    );

    return true;
}


// 保存抓包统计信息
void saveStatistics(
    const string& output_file,
    const string& switch_name,
    int memory_bytes
) {

    string statistics_file = output_file;

    size_t pos = statistics_file.find_last_of('.');

    if (pos != string::npos) {
        statistics_file = statistics_file.substr(0, pos);
    }

    statistics_file += "_statistics.txt";

    ofstream out(statistics_file.c_str());

    if (!out.is_open()) {
        cerr << "[ERROR] Cannot save statistics: "
             << statistics_file << endl;
        return;
    }

    out << "Switch: " << switch_name << endl;
    out << "CM memory bytes: " << memory_bytes << endl;
    out << "CM memory KB: " << memory_bytes / 1024.0 << endl;
    out << "CM depth: " << CM_DEPTH << endl;

    out << "Raw captured packets: "
        << raw_packet_count.load() << endl;

    out << "Parsed TCP/UDP packets: "
        << parsed_packet_count.load() << endl;

    out << "Parse failed packets: "
        << parse_fail_count.load() << endl;

    out << "CM insert operations: "
        << insert_count.load() << endl;

    out.close();

    cout << "[SAVED] Statistics: "
         << statistics_file << endl;
}


// 每个交换机端口一个抓包线程
void captureInterface(
    string interface_name
) {

    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_t* handle = pcap_open_live(
        interface_name.c_str(),
        65535,
        1,
        200,
        errbuf
    );

    if (handle == nullptr) {

        cerr << "[ERROR] "
             << interface_name
             << ": "
             << errbuf
             << endl;

        return;
    }

    // 保留原有设置：只捕获进入接口方向的数据包
    if (pcap_setdirection(handle, PCAP_D_IN) != 0) {

        cerr << "[WARNING] Cannot set incoming direction for "
             << interface_name << endl;
    }

    cout << "[START] Capturing "
         << interface_name << endl;

    while (running.load()) {

        struct pcap_pkthdr* header;
        const u_char* packet;

        int ret = pcap_next_ex(
            handle,
            &header,
            &packet
        );

        if (ret == 0)
            continue;

        if (ret == -1) {

            cerr << "[ERROR] Capture failed on "
                 << interface_name << ": "
                 << pcap_geterr(handle)
                 << endl;

            break;
        }

        if (ret == -2)
            break;

        // libpcap 成功交付一个数据包
        raw_packet_count.fetch_add(1);

        uint8_t key[KEY_LENGTH];

        // 提取五元组
        if (!extractKey(
                packet,
                header->caplen,
                key
            )) {

            parse_fail_count.fetch_add(1);
            continue;
        }

        parsed_packet_count.fetch_add(1);

        // 插入 CM Sketch
        {
            lock_guard<mutex> lock(cm_mutex);

            cm->insert(key, 1);
        }

        insert_count.fetch_add(1);
    }

    pcap_close(handle);

    cout << "[STOP] "
         << interface_name
         << endl;
}


int main(int argc, char* argv[])
{
    /*
       参数格式：

       ./cm_capture
       switch_name
       output.csv
       memory_bytes
       depth
       interface1
       interface2
       ...
    */

    if (argc < 6) {

        cerr << "Usage: sudo ./cm_capture "
             << "switch_name output.csv memory_bytes depth "
             << "interface1 interface2 ..."
             << endl;

        return 1;
    }

    string switch_name = argv[1];

    string output_file = argv[2];

    int memory_bytes = 0;
    int configured_depth = 0;

    try {

        memory_bytes = stoi(argv[3]);

        configured_depth = stoi(argv[4]);

    } catch (...) {

        cerr << "[ERROR] Invalid memory or depth argument."
             << endl;

        return 1;
    }

    // 检查内存参数
    if (memory_bytes < CM_DEPTH * 4) {

        cerr << "[ERROR] Memory is too small."
             << endl;

        return 1;
    }

    // 当前模板深度固定为 2
    if (configured_depth != CM_DEPTH) {

        cerr << "[ERROR] Configured depth must be "
             << CM_DEPTH << endl;

        return 1;
    }

    signal(SIGINT, stopHandler);
    signal(SIGTERM, stopHandler);

    // 创建当前交换机独立的 CM Sketch
    try {

        cm = new CMSketch<KEY_LENGTH, CM_DEPTH>(
            memory_bytes
        );

    } catch (const exception& e) {

        cerr << "[ERROR] Cannot create CM Sketch: "
             << e.what() << endl;

        return 1;
    }

    cout << "==================================" << endl;
    cout << "Switch: " << switch_name << endl;
    cout << "CM memory: " << memory_bytes << " bytes" << endl;
    cout << "CM memory: " << memory_bytes / 1024.0 << " KB" << endl;
    cout << "CM depth: " << CM_DEPTH << endl;
    cout << "Interfaces: " << argc - 5 << endl;
    cout << "==================================" << endl;

    vector<thread> workers;

    // 每个接口一个线程
    // 同一交换机的所有接口共享一个 Sketch
    for (int i = 5; i < argc; i++) {

        string interface_name = argv[i];

        workers.emplace_back(
            captureInterface,
            interface_name
        );
    }

    cout << "[RUNNING] Press Ctrl+C to stop "
         << switch_name << endl;

    // 等待所有抓包线程结束
    for (auto& worker : workers) {

        if (worker.joinable()) {
            worker.join();
        }
    }

    cout << "\n[STOPPED] "
         << switch_name << endl;

    // 输出统计信息
    cout << "\n========== Capture Statistics =========="
         << endl;

    cout << "Raw captured packets: "
         << raw_packet_count.load() << endl;

    cout << "Parsed TCP/UDP packets: "
         << parsed_packet_count.load() << endl;

    cout << "Parse failed packets: "
         << parse_fail_count.load() << endl;

    cout << "CM insert operations: "
         << insert_count.load() << endl;

    cout << "========================================"
         << endl;

    // 导出原始 CM 计数器
    {
        lock_guard<mutex> lock(cm_mutex);

        cm->save_raw_counters(output_file);
    }

    cout << "[SAVED] "
         << output_file
         << endl;

    // 保存统计文件
    saveStatistics(
        output_file,
        switch_name,
        memory_bytes
    );

    delete cm;
    cm = nullptr;

    return 0;
}
