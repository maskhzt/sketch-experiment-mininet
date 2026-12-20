#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# py exec(open('/home/mininet/sketch-experiment/traffic/run_flows.py').read(), globals())
# 加载到mininet里面
# py run_experiment(net)
# 跑发流实验

"""
Mininet UDP 多流发送程序

flows.txt 每行格式：
src_host,dst_host,rate_mbps,payload_bytes,duration_sec

例如：
h1,h2,0.01,64,60
h1,h2,0.01,64,60
h2,h3,0.02,128,60

说明：
1. 自动从 Mininet 获取主机 IP。
2. 每台源主机的源端口从 20000 开始递增。
3. 目的端口统一为 5000。
4. 每行配置代表一条独立 UDP 流。
5. 不需要启动接收端。
"""

import os
import sys
import json
import time
import socket
import argparse
import subprocess
from collections import defaultdict


# =========================
# 路径和实验参数
# =========================

def _find_base_dir():
    cands = []

    here = globals().get("__file__")
    if here:
        cands.append(os.path.dirname(os.path.abspath(here)))

    # 从 cwd 开始，向上找最多 5 层，同时尝试 cwd 和 cwd/traffic
    d = os.getcwd()
    for _ in range(5):
        cands.append(d)
        cands.append(os.path.join(d, "traffic"))
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent

    for c in cands:
        if os.path.isfile(os.path.join(c, "run_flows.py")):
            return c

    raise RuntimeError(
        "无法定位 run_flows.py 所在目录。\n"
        "请先 cd 到项目根或 traffic/ 目录，再启动 sudo mn。"
    )


BASE_DIR = _find_base_dir()


FLOW_FILE = os.path.join(BASE_DIR, "flows.txt")
LOG_DIR = os.path.join(BASE_DIR, "logs")

# worker 启动时使用的脚本绝对路径
SCRIPT_PATH = os.path.join(BASE_DIR, "run_flows.py")

DEST_PORT = 5000
START_SRC_PORT = 20000
MAX_SLEEP = 0.005


# =========================
# 读取流量配置
# =========================

def load_flows(net):

    flows = []
    next_port = defaultdict(lambda: START_SRC_PORT)

    if not os.path.exists(FLOW_FILE):
        raise FileNotFoundError(
            "找不到流量文件：" + FLOW_FILE
        )

    with open(FLOW_FILE, "r", encoding="utf-8") as f:

        for line_no, line in enumerate(f, 1):

            line = line.strip()

            if not line or line.startswith("#"):
                continue

            parts = [x.strip() for x in line.split(",")]

            if len(parts) != 5:
                raise ValueError(
                    f"第 {line_no} 行格式错误，"
                    "应为 src_host,dst_host,rate_mbps,"
                    "payload_bytes,duration_sec"
                )

            src_name, dst_name = parts[0], parts[1]

            try:
                rate = float(parts[2])
                size = int(parts[3])
                duration = float(parts[4])
            except ValueError:
                raise ValueError(
                    f"第 {line_no} 行存在非法数字"
                )

            if rate <= 0 or duration <= 0:
                raise ValueError(
                    f"第 {line_no} 行速率和持续时间必须大于 0"
                )

            if not 1 <= size <= 65507:
                raise ValueError(
                    f"第 {line_no} 行 UDP 负载大小必须在 1~65507 字节之间"
                )

            src_host = net.getNodeByName(src_name)
            dst_host = net.getNodeByName(dst_name)

            if src_host is None or dst_host is None:
                raise ValueError(
                    f"第 {line_no} 行主机不存在：{src_name} 或 {dst_name}"
                )

            src_ip = src_host.IP()
            dst_ip = dst_host.IP()

            if not src_ip or not dst_ip:
                raise ValueError(
                    f"第 {line_no} 行无法获取主机 IP"
                )

            # 每台源主机独立分配端口
            src_port = next_port[src_name]

            if src_port > 65535:
                raise ValueError(
                    f"{src_name} 的源端口已经用完"
                )

            next_port[src_name] += 1

            flows.append({
                "flow_id": len(flows) + 1,
                "src_host": src_name,
                "dst_host": dst_name,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": DEST_PORT,
                "rate_mbps": rate,
                "payload_bytes": size,
                "duration_sec": duration
            })

    if not flows:
        raise ValueError("flows.txt 中没有有效流")

    return flows


# =========================
# Worker：实际发送 UDP 数据包
# =========================

def worker(config_file):

    with open(config_file, "r", encoding="utf-8") as f:
        flows = json.load(f)

    sockets = []
    stats = []

    try:

        # 创建每条流对应的 socket
        for flow in flows:

            sock = socket.socket(
                socket.AF_INET,
                socket.SOCK_DGRAM
            )

            sockets.append(sock)

            sock.bind((
                flow["src_ip"],
                flow["src_port"]
            ))

            interval = (
                flow["payload_bytes"] * 8
                / (flow["rate_mbps"] * 1000000)
            )

            stats.append({
                **flow,
                "interval": interval,
                "next_send": 0,
                "sent_packets": 0,
                "sent_bytes": 0
            })

        # 所有流从该 worker 初始化完成后开始计时
        start_time = time.monotonic()

        for item in stats:
            item["next_send"] = start_time
            item["end_time"] = (
                start_time + item["duration_sec"]
            )

        print(
            f"Worker 启动：{len(stats)} 条流",
            flush=True
        )

        # 轮询调度所有 UDP 流
        while True:

            now = time.monotonic()

            active = False
            next_wait = MAX_SLEEP

            for i, item in enumerate(stats):

                if now >= item["end_time"]:
                    continue

                active = True

                wait_time = item["next_send"] - now

                if wait_time > 0:
                    next_wait = min(next_wait, wait_time)
                    continue

                payload = b"\x00" * item["payload_bytes"]

                sockets[i].sendto(
                    payload,
                    (item["dst_ip"], item["dst_port"])
                )

                item["sent_packets"] += 1
                item["sent_bytes"] += item["payload_bytes"]

                # 按计划发送时间推进，减少累计调度误差
                item["next_send"] += item["interval"]

                # 避免程序延迟后连续突发补发
                current = time.monotonic()
                if item["next_send"] < current:
                    item["next_send"] = current

            if not active:
                break

            if next_wait > 0:
                time.sleep(min(next_wait, MAX_SLEEP))

        # 保存发送统计结果
        result_file = config_file.replace(
            ".json", "_result.json"
        )

        result = []

        for item in stats:

            result.append({
                "flow_id": item["flow_id"],
                "src_host": item["src_host"],
                "dst_host": item["dst_host"],
                "src_ip": item["src_ip"],
                "dst_ip": item["dst_ip"],
                "src_port": item["src_port"],
                "dst_port": item["dst_port"],
                "rate_mbps": item["rate_mbps"],
                "payload_bytes": item["payload_bytes"],
                "duration_sec": item["duration_sec"],
                "sent_packets": item["sent_packets"],
                "sent_bytes": item["sent_bytes"]
            })

        with open(result_file, "w", encoding="utf-8") as f:
            json.dump(
                result,
                f,
                indent=4,
                ensure_ascii=False
            )

        print(
            f"Worker 完成：{len(stats)} 条流，"
            f"结果保存在 {result_file}",
            flush=True
        )

    finally:

        for sock in sockets:
            sock.close()


# =========================
# Mininet：启动所有发流主机
# =========================

def run_experiment(net):

    os.makedirs(LOG_DIR, exist_ok=True)

    # 读取文件并分配 IP、端口
    flows = load_flows(net)

    # 按源主机分组
    grouped_flows = defaultdict(list)

    for flow in flows:
        grouped_flows[flow["src_host"]].append(flow)

    print("\n========== 流量配置 ==========")
    print(f"总流数：{len(flows)}")
    print(f"参与发流主机数：{len(grouped_flows)}")

    for host_name, host_flows in grouped_flows.items():
        print(f"{host_name}: {len(host_flows)} 条流")

    print("==============================\n")

    processes = []

    try:

        # 启动每台源主机的 worker
        for host_name, host_flows in grouped_flows.items():

            config_file = os.path.join(
                LOG_DIR,
                f"{host_name}_config.json"
            )

            log_file = os.path.join(
                LOG_DIR,
                f"{host_name}_sender.log"
            )

            with open(config_file, "w", encoding="utf-8") as f:
                json.dump(
                    host_flows,
                    f,
                    indent=4,
                    ensure_ascii=False
                )

            host = net.getNodeByName(host_name)

            log_handle = open(
                log_file,
                "w",
                buffering=1
            )

            proc = host.popen(
                [
                    sys.executable,
                    SCRIPT_PATH,
                    "--worker",
                    config_file
                ],
                stdout=log_handle,
                stderr=subprocess.STDOUT
            )

            processes.append({
                "host": host_name,
                "process": proc,
                "log_handle": log_handle
            })

            print(
                f"已启动 {host_name}："
                f"{len(host_flows)} 条流"
            )

        print("\n所有 worker 已启动，等待实验结束...\n")

        # 轮询所有进程状态
        while True:

            running = 0

            for item in processes:

                code = item["process"].poll()

                if code is None:
                    running += 1

                elif code != 0:
                    raise RuntimeError(
                        f"{item['host']} worker 异常退出，"
                        f"退出码：{code}，"
                        f"请检查对应日志"
                    )

            if running == 0:
                break

            time.sleep(0.5)

    except KeyboardInterrupt:

        print("\n收到中断信号，停止所有 worker...")

        for item in processes:
            if item["process"].poll() is None:
                item["process"].terminate()

        for item in processes:
            item["process"].wait()

    except Exception:

        for item in processes:
            if item["process"].poll() is None:
                item["process"].terminate()

        for item in processes:
            item["process"].wait()

        raise

    finally:

        for item in processes:
            item["log_handle"].close()

    print("\n========== 流量实验结束 ==========")
    print(f"日志及结果目录：{LOG_DIR}")
    print("==================================\n")


# =========================
# Worker 程序入口
# =========================

if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--worker",
        action="store_true"
    )

    parser.add_argument(
        "config",
        nargs="?"
    )

    args = parser.parse_args()

    if args.worker:

        if not args.config:
            raise ValueError("缺少 worker 配置文件")

        worker(args.config)
